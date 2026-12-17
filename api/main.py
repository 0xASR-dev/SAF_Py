"""
SAF-Py FastAPI Application
==========================

REST API for the Security Automation Framework.
"""

import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Load environment
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from saf_py.core.logger import get_logger
from saf_py.database.connection import init_db, SessionLocal
from saf_py.scheduler import scheduler, load_scheduled_scans
from api.routes import auth, scans, alerts, reports, scheduled, dashboard


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan - startup and shutdown."""
    logger.info("Starting SAF-Py API")
    init_db()

    # In-process scheduler: run a single API worker, or each worker would run every job.
    if os.getenv("SCHEDULER_ENABLED", "True").lower() == "true":
        if scheduler.start():
            load_scheduled_scans(SessionLocal)
        else:
            logger.warning("Scheduler could not start; scheduled scans will not run")

    yield

    scheduler.stop()
    logger.info("SAF-Py API stopped")


logger = get_logger('saf_py.api')

# Create FastAPI app
app = FastAPI(
    title="SAF-Py Security Automation Framework",
    description="REST API for security scanning, log analysis, and threat detection",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
    redirect_slashes=False  # Prevent 307 redirects that lose auth headers
)

# CORS middleware for Vue.js frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",  # Vite dev server
        "http://localhost:3000",  # Alternative
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(auth.router, prefix="/api/auth", tags=["Authentication"])
app.include_router(scans.router, prefix="/api/scans", tags=["Scans"])
app.include_router(alerts.router, prefix="/api/alerts", tags=["Alerts"])
app.include_router(reports.router, prefix="/api/reports", tags=["Reports"])
app.include_router(scheduled.router, prefix="/api/scheduled", tags=["Scheduled Scans"])
app.include_router(dashboard.router, prefix="/api/dashboard", tags=["Dashboard"])


@app.get("/", tags=["Health"])
async def root():
    """Root endpoint - health check."""
    return {
        "name": "SAF-Py Security Automation Framework",
        "version": "2.0.0",
        "status": "running",
        "docs": "/docs"
    }


@app.get("/health", tags=["Health"])
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    
    host = os.getenv("API_HOST", "0.0.0.0")
    port = int(os.getenv("API_PORT", 8000))
    debug = os.getenv("DEBUG", "False").lower() == "true"
    
    uvicorn.run(
        "api.main:app",
        host=host,
        port=port,
        reload=debug
    )
