from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session
from app.database.connection import get_db
from app.schemas.user_schema import UserCreate, UserLogin, UserResponse, ForgotPasswordRequest
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication Gateway"])

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(user_data: UserCreate, db: Session = Depends(get_db)):
    """
    Registers a new DevOps operator node profile with unique access credentials.
    """
    return AuthService.register_user(db, user_data)


@router.post("/login")
def login(
    response: Response,
    request: Request,
    login_data: UserLogin,
    db: Session = Depends(get_db)
):
    """
    Authenticates operator access and creates an active session.
    Sets secure session identifiers in HTTP-only cookies and responses.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    session = AuthService.login_user(db, login_data, ip_address, user_agent)

    # Set secure HTTP-only cookie for session active validation
    response.set_cookie(
        key="session_id",
        value=session.session_id,
        httponly=True,
        samesite="lax",
        secure=False,  # Set to True in production over HTTPS
        max_age=86400  # 24 hours
    )

    # Return success payload mimicking expected frontend handshake outputs
    return {
        "status": "success",
        "message": "Authentication handshake successful",
        "username": session.user.username,
        "email": session.user.email,
        "session_id": session.session_id
    }


@router.post("/forgot-password")
def forgot_password(data: ForgotPasswordRequest, db: Session = Depends(get_db)):
    """
    Dispatches security reset handshake instructions.
    """
    AuthService.handle_forgot_password(db, data.email)
    return {
        "status": "success",
        "message": "Reset handshake dispatched successfully."
    }


@router.post("/logout")
def logout(response: Response):
    """
    Terminates active operator session and purges local storage tokens.
    """
    response.delete_cookie("session_id")
    return {
        "status": "success",
        "message": "Session terminated successfully"
    }
