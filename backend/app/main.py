"""Main FastAPI application."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import init_db
from app.api import api_router

# Initialize database
init_db()

# Create FastAPI app
app = FastAPI(
    title="PipelineShield",
    description="CI/CD Security Scanner for GitHub Actions and Pipeline Configs",
    version="1.0.0",
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API routes
app.include_router(api_router, prefix="/api")


@app.get("/healthz")
def health_check():
    """Health check endpoint."""
    return {"status": "healthy"}


@app.get("/")
def root():
    """Root endpoint."""
    return {
        "name": "PipelineShield",
        "version": "1.0.0",
        "description": "CI/CD Security Scanner",
    }
