import os
import hmac
import secrets
from dotenv import load_dotenv
from fastapi import FastAPI,Request,Form,Depends
from fastapi.responses import HTMLResponse,RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from sqlalchemy.orm import Session
from database import Base,engine,get_db
from model import User
from security import hash_password,verify_password

load_dotenv()
SECRET_KEY=os.getenv("SESSION_SECRET")
if not SECRET_KEY:
    raise ValueError("SESSION_SECRET is missing in .env")
Base.metadata.create_all(bind=engine)
app=FastAPI()
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=False
)

templates=Jinja2Templates(directory="templates")

def get_csrf_token(request):
    if "csrf_token" not in request.session:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"]=token
        print(token)
    return request.session["csrf_token"]

def validate_csrf(request,token):
    saved_token=request.session.get("csrf_token")
    return bool(saved_token and token and hmac.compare_digest(saved_token,token))

def get_current_user(request,db):
    user_id=request.session.get("user_id")
    if not user_id:
        return None
    user=db.query(User).filter(User.id==user_id).first()
    if not user:
        request.session.clear()
    return user

@app.get("/",response_class=HTMLResponse)
def home(request:Request,db:Session=Depends(get_db)):
    user=get_current_user(request,db)
    return templates.TemplateResponse(
        request=request,
        name="home.html",
        context={
            "user":user,
            "csrf_token":get_csrf_token(request)
        }
    )

@app.get("/register",response_class=HTMLResponse)
def register_page(request:Request):
    return templates.TemplateResponse(
        request=request,
        name="register.html",
        context={"csrf_token":get_csrf_token(request)}
    )

@app.post("/register",response_class=HTMLResponse)
def register_user(
    request:Request,
    name:str=Form(...),
    email:str=Form(...),
    password:str=Form(...),
    csrf_token:str=Form(""),
    db:Session=Depends(get_db)
):
    if not validate_csrf(request,csrf_token):
        return HTMLResponse("Invalid CSRF token. Reload the page.",status_code=403)
    name=name.strip()
    email=email.strip().lower()
    if not name or not email or not password:
        error="All fields are required."
    elif len(name)>100:
        error="Name must be under 100 characters."
    elif len(email)>150:
        error="Email must be under 150 characters."
    elif len(password)<8:
        error="Password must contain at least 8 characters."
    elif db.query(User).filter(User.email==email).first():
        error="Email already registered."
    else:
        new_user=User(
            name=name,
            email=email,
            password_hash=hash_password(password),
            role="student"
        )
        db.add(new_user)
        db.commit()
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "message":"Registration successful. Please login.",
                "csrf_token":get_csrf_token(request)
            }
        )
    return templates.TemplateResponse(
        request=request,
        name="register.html",
        context={
            "error":error,
            "csrf_token":get_csrf_token(request)
        }
    )

@app.get("/login",response_class=HTMLResponse)
def login_page(request:Request):
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"csrf_token":get_csrf_token(request)}
    )

@app.post("/login",response_class=HTMLResponse)
def login_user(
    request:Request,
    email:str=Form(...),
    password:str=Form(...),
    csrf_token:str=Form(""),
    db:Session=Depends(get_db)
):
    if not validate_csrf(request,csrf_token):
        return HTMLResponse("Invalid CSRF token. Reload the page.",status_code=403)
    email=email.strip().lower()
    user=db.query(User).filter(User.email==email).first()
    if not user or not verify_password(password,user.password_hash):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error":"Invalid email or password.",
                "csrf_token":get_csrf_token(request)
            }
        )
    request.session.clear()
    request.session["user_id"]=user.id
    get_csrf_token(request)
    return RedirectResponse("/dashboard",status_code=303)

@app.get("/dashboard",response_class=HTMLResponse)
def dashboard(request:Request,db:Session=Depends(get_db)):
    user=get_current_user(request,db)
    if not user:
        return RedirectResponse("/login",status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="dash.html",
        context={
            "user":user,
            "csrf_token":get_csrf_token(request)
        }
    )

@app.get("/edit",response_class=HTMLResponse)
def edit_page(request:Request,db:Session=Depends(get_db)):
    user=get_current_user(request,db)
    if not user:
        return RedirectResponse("/login",status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="edit.html",
        context={
            "user":user,
            "csrf_token":get_csrf_token(request)
        }
    )

@app.post("/update",response_class=HTMLResponse)
def update_profile(
    request:Request,
    name:str=Form(...),
    email:str=Form(...),
    password:str=Form(""),
    csrf_token:str=Form(""),
    db:Session=Depends(get_db)
):
    if not validate_csrf(request,csrf_token):
        return HTMLResponse("Invalid CSRF token. Reload the page.",status_code=403)
    user=get_current_user(request,db)
    if not user:
        return RedirectResponse("/login",status_code=303)
    name=name.strip()
    email=email.strip().lower()
    if not name or not email:
        error="Name and email are required."
    elif len(name)>100 or len(email)>150:
        error="Name or email is too long."
    elif password and len(password)<8:
        error="New password must contain at least 8 characters."
    else:
        existing=db.query(User).filter(
            User.email==email,
            User.id!=user.id
        ).first()
        if existing:
            error="This email is already used by another account."
        else:
            user.name=name
            user.email=email
            if password:
                user.password_hash=hash_password(password)
            db.commit()
            return RedirectResponse("/dashboard",status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="edit.html",
        context={
            "user":user,
            "error":error,
            "csrf_token":get_csrf_token(request)
        }
    )

@app.post("/delete-account")
def delete_account(
    request:Request,
    csrf_token:str=Form(""),
    db:Session=Depends(get_db)
):
    if not validate_csrf(request,csrf_token):
        return HTMLResponse("Invalid CSRF token. Reload the page.",status_code=403)
    user=get_current_user(request,db)
    if not user:
        return RedirectResponse("/login",status_code=303)
    db.delete(user)
    db.commit()
    request.session.clear()
    return RedirectResponse("/",status_code=303)

@app.post("/logout")
def logout(
    request:Request,
    csrf_token:str=Form(""),
):
    if not validate_csrf(request,csrf_token):
        return HTMLResponse("Invalid CSRF token. Reload the page.",status_code=403)
    request.session.clear()
    return RedirectResponse("/",status_code=303) 