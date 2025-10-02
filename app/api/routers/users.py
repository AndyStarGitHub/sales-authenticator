from fastapi import APIRouter, Depends
from pydantic import BaseModel, EmailStr
from app.api.deps import get_current_user
from app.db.models import User

router = APIRouter(prefix="/api/v1/users", tags=["users"])


class MeOut(BaseModel):
    id: str
    email: EmailStr
    name: str | None


@router.get("/me", response_model=MeOut)
async def me(user: User = Depends(get_current_user)):
    return MeOut(id=str(user.id), email=user.email, name=user.name)
