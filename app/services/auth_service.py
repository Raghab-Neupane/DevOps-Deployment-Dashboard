import uuid
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from fastapi import HTTPException, status
from app.models.user import User, LoginSession
from app.schemas.user_schema import UserCreate, UserLogin
from app.utils.hashing import hash_password, verify_password
from app.utils.logger import logger
import smtplib
from email.mime.text import MIMEText

class AuthService:
    """
    Service class encapsulating authentication, session governance, and recovery dispatch.
    """

    @staticmethod
    def register_user(db: Session, user_data: UserCreate) -> User:
        """
        Creates a new operator node record inside the database with unique attribute validation.
        """
        # Validate unique username
        existing_user = db.query(User).filter(User.username == user_data.username).first()
        if existing_user:
            logger.warning(f"Registration aborted: Operator key '{user_data.username}' is already occupied.")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This access username is already taken."
            )

        # Validate unique email
        existing_email = db.query(User).filter(User.email == user_data.email).first()
        if existing_email:
            logger.warning(f"Registration aborted: Email identity '{user_data.email}' is already occupied.")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This identity email is already registered."
            )

        # Securely hash the password and insert to DB
        hashed = hash_password(user_data.password)
        new_user = User(
            username=user_data.username,
            email=user_data.email,
            password_hash=hashed
        )
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
        logger.info(f"Successfully registered operator node: {new_user.username}")
        return new_user

    @staticmethod
    def login_user(db: Session, login_data: UserLogin, ip_address: str = None, user_agent: str = None) -> LoginSession:
        """
        Authenticates credentials, updates session history, and establishes a new active session.
        """
        user = db.query(User).filter(User.username == login_data.username).first()
        if not user or not verify_password(login_data.password, user.password_hash):
            logger.warning(f"Failed authentication attempt for username: {login_data.username}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Failed to connect to gateway server. Verify your credentials."
            )

        if not user.is_active:
            logger.warning(f"Authentication attempt rejected: {user.username} account status is INACTIVE.")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operator account is currently deactivated."
            )

        # Active Session control: invalidate previous active sessions for this operator
        db.query(LoginSession).filter(
            LoginSession.user_id == user.id,
            LoginSession.is_active == True
        ).update({"is_active": False})

        # Generate a new session key
        session_id = str(uuid.uuid4())
        # Default session duration: 24 hours
        expires_at = datetime.utcnow() + timedelta(hours=24)

        new_session = LoginSession(
            user_id=user.id,
            session_id=session_id,
            login_ip=ip_address,
            user_agent=user_agent,
            expires_at=expires_at
        )
        db.add(new_session)
        db.commit()
        db.refresh(new_session)
        logger.info(f"Active DevOps session established for {user.username} (Session token: {session_id})")
        return new_session

    @staticmethod
    def handle_forgot_password(db: Session, email: str) -> bool:
        """
        Dispatches recovery instructions. If Mailpit SMTP on port 1025 is available, dispatches it.
        Otherwise, writes generated reset handshake link to standard backend logs.
        """
        user = db.query(User).filter(User.email == email).first()
        if not user:
            # Prevent user enumeration attacks by returning generic success
            logger.warning(f"Recovery token requested for unregistered email identity: {email}")
            return True

        # Generate a recovery handshake link
        reset_token = str(uuid.uuid4())
        reset_link = f"http://localhost:5173/reset-password?token={reset_token}"
        
        logger.info(f"[SECURITY HANDSHAKE] Password reset token generated for operator '{user.username}':")
        logger.info(f"==> Recovery Link: {reset_link}")

        # Send SMTP mail to Mailpit (localhost:1025)
        try:
            msg = MIMEText(
                f"Hello {user.username},\n\n"
                f"A secure gateway reset has been requested for your DevOps node profile.\n"
                f"Please reset your security passcode by clicking the link below:\n\n"
                f"{reset_link}\n\n"
                f"If you did not request this, contact your cluster administrator immediately.\n"
            )
            msg['Subject'] = 'DevOps Gateway Security Passcode Handshake Reset'
            msg['From'] = 'security@devops-cluster.local'
            msg['To'] = email

            with smtplib.SMTP('localhost', 1025, timeout=3) as server:
                server.send_message(msg)
            logger.info(f"Mailpit recovery dispatch successful for {email}")
        except Exception as e:
            logger.info(f"Mailpit SMTP offline ({str(e)}). Staged link in standard console output above.")

        return True
