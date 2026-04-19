import hashlib
import hmac
import os
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from starlette.middleware.sessions import SessionMiddleware

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "users.db"
DATABASE_URL = f"sqlite:///{DB_PATH}"
SESSION_SECRET = os.getenv("SESSION_SECRET", "change-this-secret-key")

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)

app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000
    ).hex()
    return f"{salt}${password_hash}"

def verify_password(password: str, stored_value: str) -> bool:
    salt, saved_hash = stored_value.split("$", 1)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000
    ).hex()
    return hmac.compare_digest(password_hash, saved_hash)

def init_db() -> None:
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_user_by_username(db: Session, username: str):
    return db.query(User).filter(User.username == username).first()

def get_user_by_id(db: Session, user_id: int):
    return db.query(User).filter(User.id == user_id).first()

init_db()

@app.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    user_id = request.session.get("user_id")
    user = get_user_by_id(db, user_id) if user_id else None
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "user": user},
    )

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(
        "register.html",
        {"request": request, "error": None},
    )

@app.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    username = username.strip()
    if not username or not password:
        return templates.TemplateResponse(
            "register.html",
            {"request": request, "error": "Заповніть всі поля"},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    if get_user_by_username(db, username):
        return templates.TemplateResponse(
            "register.html",
            {"request": request, "error": "Юзер вже існує"},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    user = User(username=username, password_hash=hash_password(password))
    db.add(user)
    db.commit()

    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "error": None},
    )

@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = get_user_by_username(db, username.strip())
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Невірний логін або пароль"},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    request.session["user_id"] = user.id
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/course/python", response_class=HTMLResponse)
def python_course(request: Request):
    return templates.TemplateResponse("python.html", {"request": request})


@app.get("/course/html", response_class=HTMLResponse)
def html_course(request: Request):
    return templates.TemplateResponse("html.html", {"request": request})


@app.get("/course/javascript", response_class=HTMLResponse)
def javascript_course(request: Request):
    return templates.TemplateResponse("javascript.html", {"request": request})

@app.get("/profile", response_class=HTMLResponse)
def profile_page(request: Request, db: Session = Depends(get_db)):
    user_id = request.session.get("user_id")
    user = get_user_by_id(db, user_id) if user_id else None
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(
        "profile.html",
        {"request": request, "user": user},
    )

@app.post("/change-username")
def change_username(
    request: Request,
    new_username: str = Form(...),
    db: Session = Depends(get_db),
):
    user_id = request.session.get("user_id")
    user = get_user_by_id(db, user_id)

    if get_user_by_username(db, new_username):
        return {"status": "error", "message": "Username зайнятий"}

    user.username = new_username
    db.commit()

    return {"status": "ok"}

@app.post("/change-password")
def change_password(
    request: Request,
    old_password: str = Form(...),
    new_password: str = Form(...),
    db: Session = Depends(get_db),
):
    user_id = request.session.get("user_id")
    user = get_user_by_id(db, user_id)

    if not verify_password(old_password, user.password_hash):
        return {"status": "error", "message": "Невірний пароль"}

    user.password_hash = hash_password(new_password)
    db.commit()

    return {"status": "ok"}