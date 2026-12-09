import datetime as dt
import enum
import hashlib
import os
import subprocess
import sqlite3
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from passlib.context import CryptContext
from apscheduler.schedulers.background import BackgroundScheduler
from pydantic import BaseModel, ConfigDict
from pydantic_settings import BaseSettings
from sqlalchemy import Boolean, DateTime, Enum, Float, ForeignKey, Integer, String, Text, create_engine, func, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


class Settings(BaseSettings):
    database_url: str = "sqlite:///./dbadmin_demo.db"
    postgres_password: str = ""
    secret_key: str = "replace-this-with-a-long-random-secret"
    access_token_minutes: int = 60
    admin_password: str = "Admin123!"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    backup_dir: str = "./backups"
    monitoring_interval_seconds: int = 60

    class Config:
        env_file = ".env"


settings = Settings()
engine = create_engine(settings.database_url, pool_pre_ping=True,
                       connect_args={"check_same_thread": False} if settings.database_url.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class Role(str, enum.Enum):
    admin = "admin"
    operator = "operator"
    viewer = "viewer"


class Severity(str, enum.Enum):
    info = "info"
    warning = "warning"
    critical = "critical"


class JobStatus(str, enum.Enum):
    running = "running"
    success = "success"
    failed = "failed"


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(180), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[Role] = mapped_column(Enum(Role), default=Role.viewer)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(180))
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.warning)
    source: Mapped[str] = mapped_column(String(80), default="health-check")
    resolved: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Backup(Base):
    __tablename__ = "backups"
    id: Mapped[int] = mapped_column(primary_key=True)
    filename: Mapped[str] = mapped_column(String(255))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    checksum: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[JobStatus] = mapped_column(Enum(JobStatus), default=JobStatus.running)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class RestoreJob(Base):
    __tablename__ = "restore_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    backup_id: Mapped[int] = mapped_column(ForeignKey("backups.id"))
    target: Mapped[str] = mapped_column(String(255))
    status: Mapped[JobStatus] = mapped_column(Enum(JobStatus), default=JobStatus.running)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor: Mapped[str] = mapped_column(String(80), index=True)
    action: Mapped[str] = mapped_column(String(100), index=True)
    resource: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class MetricSample(Base):
    __tablename__ = "metric_samples"
    id: Mapped[int] = mapped_column(primary_key=True)
    connections: Mapped[int] = mapped_column(Integer)
    transactions_committed: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    cache_hit_ratio: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth = OAuth2PasswordBearer(tokenUrl="/api/auth/token")
app = FastAPI(title="DBA Sentinel API", version="1.0.0", description="Database health, access, audit, and backup management API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[x.strip() for x in settings.cors_origins.split(",")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)
scheduler = BackgroundScheduler(daemon=True)


@app.get("/", include_in_schema=False)
def local_dashboard():
    dashboard_file = Path(__file__).parent.parent / "frontend" / "local.html"
    return FileResponse(dashboard_file) if dashboard_file.is_file() else RedirectResponse("/docs")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def audit(db: Session, actor: str, action: str, resource: str, detail: str = ""):
    db.add(AuditLog(actor=actor, action=action, resource=resource, detail=detail))
    db.commit()


def current_user(token: str = Depends(oauth), db: Session = Depends(get_db)):
    error = HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    try:
        name = jwt.decode(token, settings.secret_key, algorithms=["HS256"]).get("sub")
    except JWTError:
        raise error
    user = db.query(User).filter(User.username == name, User.active.is_(True)).first()
    if not user:
        raise error
    return user


def allow(*roles):
    def check(user: User = Depends(current_user)):
        if user.role not in roles:
            raise HTTPException(403, "Insufficient role")
        return user
    return check


class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    role: Role = Role.viewer


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    email: str
    role: Role
    active: bool
    created_at: dt.datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    message: str
    severity: Severity
    source: str
    resolved: bool
    created_at: dt.datetime


class BackupOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    filename: str
    size_bytes: int
    checksum: str
    status: JobStatus
    created_by: str
    created_at: dt.datetime
    notes: Optional[str]


class ResolveIn(BaseModel):
    resolved: bool = True


class UserUpdate(BaseModel):
    role: Optional[Role] = None
    active: Optional[bool] = None
    password: Optional[str] = None


def monitor_tick():
    """Background monitor: sample PostgreSQL and create deduplicated threshold alerts."""
    with SessionLocal() as db:
        try:
            if engine.dialect.name == "sqlite":
                result = db.execute(text("PRAGMA integrity_check")).scalar_one()
                sqlite_metrics(db)
                if result != "ok" and not db.query(Alert).filter_by(title="Database integrity check failed", resolved=False).first():
                    db.add(Alert(title="Database integrity check failed", message=str(result), severity=Severity.critical, source="sqlite-integrity"))
                db.commit()
                return
            row = db.execute(text(
                "SELECT numbackends, xact_commit, blks_read, blks_hit FROM pg_stat_database "
                "WHERE datname=current_database()"
            )).mappings().first()
            if not row:
                return
            save_metric_sample(db, row["numbackends"], row["xact_commit"],
                               row["blks_hit"] / (row["blks_read"] + row["blks_hit"]) * 100
                               if row["blks_read"] + row["blks_hit"] else 100.0)
            total = row["blks_read"] + row["blks_hit"]
            ratio = row["blks_hit"] / total * 100 if total else 100.0
            checks = [
                (row["numbackends"] >= 80, "High connection count", f"Database has {row['numbackends']} active connections (warning threshold: 80)."),
                (ratio < 90, "Low cache hit ratio", f"Cache hit ratio is {ratio:.2f}% (warning threshold: 90%)."),
            ]
            for breached, title, message in checks:
                if breached and not db.query(Alert).filter_by(title=title, resolved=False).first():
                    db.add(Alert(title=title, message=message, severity=Severity.warning, source="postgresql-metrics"))
            db.commit()
        except Exception:
            db.rollback()


@app.on_event("startup")
def startup():
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if not db.query(User).filter_by(username="admin").first():
            db.add(User(
                username="admin", email="admin@localhost",
                password_hash=pwd.hash(settings.admin_password), role=Role.admin,
            ))
            db.commit()
    scheduler.add_job(monitor_tick, "interval", seconds=max(settings.monitoring_interval_seconds, 15), id="postgres-health-monitor", replace_existing=True)
    scheduler.start()


@app.on_event("shutdown")
def shutdown():
    if scheduler.running:
        scheduler.shutdown(wait=False)


@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        return {"status": "healthy", "database": engine.dialect.name, "timestamp": dt.datetime.now(dt.timezone.utc).isoformat()}
    except Exception:
        return {"status": "degraded", "database": "unavailable"}


@app.post("/api/auth/token")
def token(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter_by(username=form.username).first()
    if not user or not user.active or not pwd.verify(form.password, user.password_hash):
        raise HTTPException(401, "Incorrect username or password")
    expiry = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=settings.access_token_minutes)
    encoded = jwt.encode({"sub": user.username, "exp": expiry}, settings.secret_key, algorithm="HS256")
    return {"access_token": encoded, "token_type": "bearer", "role": user.role.value}


@app.get("/api/auth/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user


@app.get("/api/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    latest = db.query(Backup).order_by(Backup.created_at.desc()).first()
    db_status = "healthy"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "degraded"
    return {
        "db_status": db_status, "active_alerts": db.query(Alert).filter_by(resolved=False).count(),
        "users": db.query(User).filter_by(active=True).count(), "backups": db.query(Backup).count(),
        "latest_backup": latest.created_at.isoformat() if latest else None,
        "database": engine.dialect.name, "uptime": "Monitoring active",
        "monitoring_interval_seconds": settings.monitoring_interval_seconds,
    }


@app.get("/api/alerts", response_model=list[AlertOut])
def alerts(limit: int = 50, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return db.query(Alert).order_by(Alert.created_at.desc()).limit(min(max(limit, 1), 200)).all()


@app.post("/api/alerts/{alert_id}/resolve", response_model=AlertOut)
def resolve(alert_id: int, payload: ResolveIn, db: Session = Depends(get_db), user: User = Depends(allow(Role.admin, Role.operator))):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    alert.resolved = payload.resolved
    db.commit()
    db.refresh(alert)
    audit(db, user.username, "alert.resolve", "alert", str(alert_id))
    return alert


@app.get("/api/backups", response_model=list[BackupOut])
def backups(db: Session = Depends(get_db), user: User = Depends(current_user)):
    return db.query(Backup).order_by(Backup.created_at.desc()).limit(100).all()


@app.post("/api/backups", response_model=BackupOut)
def create_backup(db: Session = Depends(get_db), user: User = Depends(allow(Role.admin, Role.operator))):
    folder = Path(settings.backup_dir)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    sqlite_mode = engine.dialect.name == "sqlite"
    filename = f"dbadmin-{stamp}.{'sqlite' if sqlite_mode else 'sql'}"
    row = Backup(filename=filename, created_by=user.username, status=JobStatus.running)
    db.add(row)
    db.commit()
    db.refresh(row)
    try:
        if sqlite_mode:
            source_url = make_url(settings.database_url)
            source_path = Path(source_url.database or "dbadmin_demo.db")
            output = folder / filename
            with sqlite3.connect(source_path) as source, sqlite3.connect(output) as destination:
                source.backup(destination)
            payload = output.read_bytes()
            row.size_bytes = output.stat().st_size
            row.checksum = hashlib.sha256(payload).hexdigest()
            row.status = JobStatus.success
            row.notes = "SQLite demo snapshot created; SHA-256 checksum recorded"
            db.commit()
            db.refresh(row)
            audit(db, user.username, "backup.create", "backup", f"{row.id}:{row.status.value}")
            return row
        database_url = make_url(settings.database_url)
        command = ["pg_dump", "--no-owner", "--no-privileges"]
        if database_url.host:
            command += ["--host", database_url.host]
        if database_url.port:
            command += ["--port", str(database_url.port)]
        if database_url.username:
            command += ["--username", database_url.username]
        if database_url.database:
            command += ["--dbname", database_url.database]
        process_env = os.environ.copy()
        if database_url.password:
            process_env["PGPASSWORD"] = database_url.password
        result = subprocess.run(
            command, capture_output=True, timeout=300, check=True, env=process_env,
        )
        output = folder / filename
        output.write_bytes(result.stdout)
        row.size_bytes = output.stat().st_size
        row.checksum = hashlib.sha256(result.stdout).hexdigest()
        row.status = JobStatus.success
        row.notes = "Backup created; SHA-256 checksum recorded"
    except Exception as exc:
        row.status = JobStatus.failed
        row.notes = f"Backup failed: {str(exc)[:300]}"
    db.commit()
    db.refresh(row)
    audit(db, user.username, "backup.create", "backup", f"{row.id}:{row.status.value}")
    return row


@app.post("/api/backups/{backup_id}/verify")
def verify_backup(backup_id: int, db: Session = Depends(get_db), user: User = Depends(allow(Role.admin, Role.operator))):
    backup = db.get(Backup, backup_id)
    if not backup:
        raise HTTPException(404, "Backup not found")
    path = Path(settings.backup_dir) / backup.filename
    if not path.exists():
        raise HTTPException(404, "Backup file is missing")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    valid = digest == backup.checksum
    audit(db, user.username, "backup.verify", "backup", f"{backup.id}:{'ok' if valid else 'checksum mismatch'}")
    return {"backup_id": backup.id, "valid": valid, "expected": backup.checksum, "actual": digest}


@app.get("/api/users", response_model=list[UserOut])
def users(db: Session = Depends(get_db), user: User = Depends(allow(Role.admin))):
    return db.query(User).order_by(User.id).all()


@app.post("/api/users", response_model=UserOut, status_code=201)
def add_user(payload: UserCreate, db: Session = Depends(get_db), user: User = Depends(allow(Role.admin))):
    if len(payload.password) < 10 or len(payload.password.encode("utf-8")) > 72:
        raise HTTPException(422, "Password must be 10–72 UTF-8 bytes")
    exists = db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first()
    if exists:
        raise HTTPException(409, "Username or email already exists")
    new_user = User(username=payload.username, email=payload.email, password_hash=pwd.hash(payload.password), role=payload.role)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    audit(db, user.username, "user.create", "user", new_user.username)
    return new_user


@app.patch("/api/users/{user_id}", response_model=UserOut)
def update_user(user_id: int, payload: UserUpdate, db: Session = Depends(get_db), actor: User = Depends(allow(Role.admin))):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(404, "User not found")
    if target.id == actor.id and (payload.active is False or payload.role not in (None, Role.admin)):
        raise HTTPException(409, "You cannot disable or demote your own administrator account")
    if payload.password is not None:
        if len(payload.password) < 10 or len(payload.password.encode("utf-8")) > 72:
            raise HTTPException(422, "Password must be 10–72 UTF-8 bytes")
        target.password_hash = pwd.hash(payload.password)
    if payload.role is not None:
        if target.role == Role.admin and payload.role != Role.admin:
            remaining = db.query(User).filter(User.role == Role.admin, User.active.is_(True), User.id != target.id).count()
            if not target.active or remaining == 0:
                raise HTTPException(409, "Keep at least one active administrator")
        target.role = payload.role
    if payload.active is not None:
        if not payload.active and target.role == Role.admin:
            remaining = db.query(User).filter(User.role == Role.admin, User.active.is_(True), User.id != target.id).count()
            if remaining == 0:
                raise HTTPException(409, "Keep at least one active administrator")
        target.active = payload.active
    db.commit()
    db.refresh(target)
    audit(db, actor.username, "user.update", "user", f"{target.username}: role={target.role.value}, active={target.active}")
    return target


@app.get("/api/backups/{backup_id}/download")
def download_backup(backup_id: int, db: Session = Depends(get_db), user: User = Depends(allow(Role.admin, Role.operator))):
    backup = db.get(Backup, backup_id)
    if not backup:
        raise HTTPException(404, "Backup not found")
    path = Path(settings.backup_dir) / backup.filename
    if not path.is_file():
        raise HTTPException(404, "Backup file is missing")
    audit(db, user.username, "backup.download", "backup", str(backup_id))
    return FileResponse(path, filename=backup.filename, media_type="application/octet-stream")


@app.post("/api/backups/{backup_id}/restore")
def restore_backup(backup_id: int, db: Session = Depends(get_db), user: User = Depends(allow(Role.admin, Role.operator))):
    backup = db.get(Backup, backup_id)
    if not backup:
        raise HTTPException(404, "Backup not found")
    source = Path(settings.backup_dir) / backup.filename
    if not source.is_file():
        raise HTTPException(404, "Backup file is missing")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    if digest != backup.checksum:
        raise HTTPException(409, "Backup checksum mismatch; restore was stopped")
    job = RestoreJob(backup_id=backup.id, target="pending", status=JobStatus.running, created_by=user.username)
    db.add(job)
    db.commit()
    db.refresh(job)
    try:
        if engine.dialect.name == "sqlite":
            restore_dir = Path(settings.backup_dir) / "restores"
            restore_dir.mkdir(parents=True, exist_ok=True)
            target_path = restore_dir / f"restore-{job.id}-{backup.filename}"
            with sqlite3.connect(source) as restored:
                if restored.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise RuntimeError("Restored SQLite snapshot failed integrity check")
            target_path.write_bytes(source.read_bytes())
            job.target = str(target_path.resolve())
            job.notes = "Recovered to a separate SQLite file; live database was not changed"
        else:
            database_url = make_url(settings.database_url)
            safe_db_name = f"dba_restore_{job.id}_{dt.datetime.now(dt.timezone.utc):%Y%m%d%H%M%S}"
            process_env = os.environ.copy()
            if database_url.password:
                process_env["PGPASSWORD"] = database_url.password
            conn_args = []
            if database_url.host:
                conn_args += ["--host", database_url.host]
            if database_url.port:
                conn_args += ["--port", str(database_url.port)]
            if database_url.username:
                conn_args += ["--username", database_url.username]
            subprocess.run(["createdb", *conn_args, "--template=template0", safe_db_name], capture_output=True, timeout=60, check=True, env=process_env)
            try:
                subprocess.run(["psql", *conn_args, "--dbname", safe_db_name, "--set", "ON_ERROR_STOP=1", "--single-transaction", "--file", str(source.resolve())], capture_output=True, timeout=300, check=True, env=process_env)
            except Exception:
                subprocess.run(["dropdb", *conn_args, safe_db_name], capture_output=True, timeout=60, env=process_env)
                raise
            job.target = safe_db_name
            job.notes = "Restored into a separate PostgreSQL database; live database was not changed"
        job.status = JobStatus.success
    except Exception as exc:
        job.status = JobStatus.failed
        job.notes = f"Restore failed: {str(exc)[:300]}"
    db.commit()
    db.refresh(job)
    audit(db, user.username, "backup.restore", "restore-job", f"{job.id}:{job.status.value}")
    if job.status == JobStatus.failed:
        raise HTTPException(500, job.notes or "Restore failed")
    return {"id": job.id, "backup_id": backup.id, "target": job.target, "status": job.status.value, "notes": job.notes, "created_at": job.created_at}


@app.get("/api/restore-jobs")
def restore_jobs(db: Session = Depends(get_db), user: User = Depends(allow(Role.admin, Role.operator))):
    jobs = db.query(RestoreJob).order_by(RestoreJob.created_at.desc()).limit(100).all()
    return [{"id": job.id, "backup_id": job.backup_id, "target": job.target, "status": job.status.value,
             "created_by": job.created_by, "created_at": job.created_at, "notes": job.notes} for job in jobs]


@app.get("/api/audit")
def audit_logs(limit: int = 100, db: Session = Depends(get_db), user: User = Depends(allow(Role.admin))):
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(max(limit, 1), 500)).all()
    return [{"id": row.id, "actor": row.actor, "action": row.action, "resource": row.resource,
             "detail": row.detail, "created_at": row.created_at} for row in rows]


@app.get("/api/metrics")
def metrics(db: Session = Depends(get_db), user: User = Depends(current_user)):
    if engine.dialect.name == "sqlite":
        return sqlite_metrics(db)
    row = db.execute(text(
        "SELECT numbackends, xact_commit, xact_rollback, blks_read, blks_hit, "
        "pg_database_size(current_database()) AS database_size_bytes "
        "FROM pg_stat_database WHERE datname=current_database()"
    )).mappings().first()
    if not row:
        raise HTTPException(503, "PostgreSQL metrics unavailable")
    total = row["blks_hit"] + row["blks_read"]
    ratio = round(row["blks_hit"] / total * 100, 2) if total else 100.0
    save_metric_sample(db, row["numbackends"], row["xact_commit"], ratio)
    return {
        "connections": row["numbackends"], "transactions_committed": row["xact_commit"],
        "transactions_rolled_back": row["xact_rollback"],
        "cache_hit_ratio": ratio, "database_size_bytes": row["database_size_bytes"],
        "source": "PostgreSQL statistics",
    }


def save_metric_sample(db: Session, connections: int, transactions_committed: Optional[int],
                       cache_hit_ratio: Optional[float]):
    latest = db.query(MetricSample).order_by(MetricSample.created_at.desc()).first()
    now = dt.datetime.now(dt.timezone.utc)
    if latest and latest.created_at.replace(tzinfo=dt.timezone.utc) > now - dt.timedelta(seconds=30):
        return
    db.add(MetricSample(connections=connections, transactions_committed=transactions_committed,
                        cache_hit_ratio=cache_hit_ratio))
    db.commit()


def sqlite_metrics(db: Session):
    db.execute(text("SELECT 1"))
    page_count = db.execute(text("PRAGMA page_count")).scalar_one()
    page_size = db.execute(text("PRAGMA page_size")).scalar_one()
    integrity = db.execute(text("PRAGMA quick_check")).scalar_one()
    checked_out = getattr(engine.pool, "checkedout", lambda: 0)()
    connections = max(1, checked_out)
    database_size_bytes = page_count * page_size
    save_metric_sample(db, connections, None, None)
    return {"connections": connections, "transactions_committed": None,
            "transactions_rolled_back": None, "cache_hit_ratio": None,
            "database_size_bytes": database_size_bytes, "integrity": integrity,
            "source": "SQLite PRAGMA and application connection pool"}


@app.get("/api/metrics/history")
def metrics_history(db: Session = Depends(get_db), user: User = Depends(current_user)):
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)
    samples = (db.query(MetricSample).filter(MetricSample.created_at >= cutoff)
               .order_by(MetricSample.created_at.asc()).limit(300).all())
    return [{"created_at": sample.created_at, "connections": sample.connections,
             "transactions_committed": sample.transactions_committed,
             "cache_hit_ratio": sample.cache_hit_ratio} for sample in samples]


@app.post("/api/monitor/run")
def run_health_check(db: Session = Depends(get_db), user: User = Depends(allow(Role.admin, Role.operator))):
    """Evaluate live PostgreSQL metrics and persist actionable threshold alerts."""
    if engine.dialect.name == "sqlite":
        result = db.execute(text("PRAGMA integrity_check")).scalar_one()
        created = []
        if result != "ok" and not db.query(Alert).filter_by(title="Database integrity check failed", resolved=False).first():
            db.add(Alert(title="Database integrity check failed", message=str(result), severity=Severity.critical, source="sqlite-integrity"))
            created.append("Database integrity check failed")
        db.commit()
        audit(db, user.username, "monitor.run", "database", f"sqlite-integrity={result}")
        return {"status": "checked", "integrity": result, "new_alerts": created}
    row = db.execute(text(
        "SELECT numbackends, blks_read, blks_hit FROM pg_stat_database "
        "WHERE datname=current_database()"
    )).mappings().first()
    if not row:
        raise HTTPException(503, "PostgreSQL metrics unavailable")
    total = row["blks_read"] + row["blks_hit"]
    hit_ratio = row["blks_hit"] / total * 100 if total else 100.0
    checks = [
        (row["numbackends"] >= 80, "High connection count", f"Database has {row['numbackends']} active connections (warning threshold: 80).", Severity.warning),
        (hit_ratio < 90, "Low cache hit ratio", f"Cache hit ratio is {hit_ratio:.2f}% (warning threshold: 90%).", Severity.warning),
    ]
    created = []
    for breached, title, message, severity in checks:
        if not breached:
            continue
        existing = db.query(Alert).filter_by(title=title, resolved=False).first()
        if not existing:
            alert = Alert(title=title, message=message, severity=severity, source="postgresql-metrics")
            db.add(alert)
            created.append(title)
    db.commit()
    audit(db, user.username, "monitor.run", "database", f"created={len(created)}")
    return {"status": "checked", "connections": row["numbackends"], "cache_hit_ratio": round(hit_ratio, 2), "new_alerts": created}
