from fastapi import FastAPI, APIRouter, HTTPException, Depends, Header
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, EmailStr, Field
from typing import List, Optional
import uuid
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
import jwt

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# JWT Configuration
JWT_SECRET = os.environ['JWT_SECRET']
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = 24

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")


# ==================== MODELS ====================
class UserSignup(BaseModel):
    email: EmailStr
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    email: str
    password_hash: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class VaultItemCreate(BaseModel):
    title: str
    username: str
    password: str
    url: Optional[str] = ""
    notes: Optional[str] = ""

class VaultItemUpdate(BaseModel):
    title: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    url: Optional[str] = None
    notes: Optional[str] = None

class VaultItem(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str
    title: str
    username: str
    password: str
    url: Optional[str] = ""
    notes: Optional[str] = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ==================== UTILITIES ====================
def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_jwt_token(user_id: str) -> str:
    expiration = datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
    payload = {
        "user_id": user_id,
        "exp": expiration
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_jwt_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

async def get_current_user(authorization: Optional[str] = Header(None)) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="Authorization header missing")
    
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header format")
    
    token = authorization.replace("Bearer ", "")
    payload = decode_jwt_token(token)
    return payload["user_id"]


# ==================== AUTH ROUTES ====================
@api_router.post("/auth/signup")
async def signup(user_data: UserSignup):
    # Check if user already exists
    existing_user = await db.users.find_one({"email": user_data.email.lower()})
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Create new user
    user = User(
        email=user_data.email.lower(),
        password_hash=hash_password(user_data.password)
    )
    
    await db.users.insert_one(user.dict())
    
    # Generate JWT token
    token = create_jwt_token(user.id)
    
    return {
        "message": "User created successfully",
        "token": token,
        "user": {"id": user.id, "email": user.email}
    }

@api_router.post("/auth/login")
async def login(user_data: UserLogin):
    # Find user
    user = await db.users.find_one({"email": user_data.email.lower()})
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    # Verify password
    if not verify_password(user_data.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    # Generate JWT token
    token = create_jwt_token(user["id"])
    
    return {
        "message": "Login successful",
        "token": token,
        "user": {"id": user["id"], "email": user["email"]}
    }


# ==================== VAULT ROUTES ====================
@api_router.get("/vault")
async def get_vault_items(user_id: str = Depends(get_current_user)):
    items = await db.vault_items.find({"user_id": user_id}).to_list(1000)
    return [VaultItem(**item) for item in items]

@api_router.post("/vault")
async def create_vault_item(item_data: VaultItemCreate, user_id: str = Depends(get_current_user)):
    vault_item = VaultItem(
        user_id=user_id,
        **item_data.dict()
    )
    
    await db.vault_items.insert_one(vault_item.dict())
    
    return {"message": "Vault item created successfully", "item": vault_item}

@api_router.put("/vault/{item_id}")
async def update_vault_item(item_id: str, item_data: VaultItemUpdate, user_id: str = Depends(get_current_user)):
    # Check if item exists and belongs to user
    existing_item = await db.vault_items.find_one({"id": item_id, "user_id": user_id})
    if not existing_item:
        raise HTTPException(status_code=404, detail="Vault item not found")
    
    # Update only provided fields
    update_data = {k: v for k, v in item_data.dict().items() if v is not None}
    update_data["updated_at"] = datetime.now(timezone.utc)
    
    await db.vault_items.update_one(
        {"id": item_id, "user_id": user_id},
        {"$set": update_data}
    )
    
    updated_item = await db.vault_items.find_one({"id": item_id})
    
    return {"message": "Vault item updated successfully", "item": VaultItem(**updated_item)}

@api_router.delete("/vault/{item_id}")
async def delete_vault_item(item_id: str, user_id: str = Depends(get_current_user)):
    # Check if item exists and belongs to user
    existing_item = await db.vault_items.find_one({"id": item_id, "user_id": user_id})
    if not existing_item:
        raise HTTPException(status_code=404, detail="Vault item not found")
    
    await db.vault_items.delete_one({"id": item_id, "user_id": user_id})
    
    return {"message": "Vault item deleted successfully"}


# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
