from pydantic import BaseModel, EmailStr, Field
from datetime import datetime
from typing import Optional

class UserBase(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, description="Operator unique access code")
    email: EmailStr = Field(..., description="Registered contact identity email")

class UserCreate(UserBase):
    password: str = Field(..., min_length=6, description="Operator security credential passcode")

class UserLogin(BaseModel):
    username: str = Field(..., description="Operator access username")
    password: str = Field(..., description="Operator security passcode")

class UserResponse(UserBase):
    id: int
    created_at: datetime
    is_active: bool

    class Config:
        from_attributes = True

class SessionResponse(BaseModel):
    session_id: str
    username: str
    email: str
    login_time: datetime
    expires_at: datetime

    class Config:
        from_attributes = True

class ForgotPasswordRequest(BaseModel):
    email: EmailStr = Field(..., description="Target recovery email identity")
