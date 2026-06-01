from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.database.connection import Base, engine
from app.routes import auth_routes
from app.utils.logger import logger

# Initialize local SQLite database schemas on startup.
# This automatically registers the User and LoginSession tables.
logger.info("Initializing DevOps gateway persistent database schema tables...")
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="DevOps Deployment Dashboard Gateway API",
    description="Secure node authentication, operator identity profile registration, and active session control.",
    version="1.0.0"
)

# CORS middleware mapping.
# Allows access from Vite local hot-reloaded development port 5173.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Attach authentication routes
app.include_router(auth_routes.router)

@app.get("/")
def read_root():
    """
    Standard health check endpoint.
    """
    return {
        "status": "online",
        "service": "DevOps Dashboard API Gateway",
        "database": "MySQL (devops_dashboard)"
    }