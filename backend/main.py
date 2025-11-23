"""
Threat Shield Pro - Backend API Service
FastAPI application providing threat detection and security services
"""

from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Dict, Optional
import uvicorn
from datetime import datetime

from src.logger import setup_logger
from config.settings import API_HOST, API_PORT, API_KEY
from models.anomaly_detector import AnomalyDetector
from backend.threat_intelligence import get_threat_intelligence

logger = setup_logger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="Threat Shield Pro API",
    description="AI-Powered Personal Cybersecurity Guardian",
    version="1.0.0"
)

# CORS middleware for desktop app
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify exact origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize ML model
detector = AnomalyDetector()
threat_intel = get_threat_intelligence()


# Pydantic models for request/response validation
class ScanRequest(BaseModel):
    """Network scan request data"""
    connections: int = Field(..., ge=0, description="Number of active connections")
    avg_packet_size: int = Field(..., ge=0, le=65535, description="Average packet size in bytes")
    protocols: Dict[str, int] = Field(..., description="Protocol distribution (TCP, UDP, etc.)")
    
    class Config:
        json_schema_extra = {
            "example": {
                "connections": 45,
                "avg_packet_size": 512,
                "protocols": {"TCP": 30, "UDP": 15}
            }
        }


class ScanResponse(BaseModel):
    """Network scan response data"""
    threat_score: int = Field(..., ge=0, le=100, description="Threat score (0-100)")
    is_anomaly: bool = Field(..., description="Whether anomalous behavior was detected")
    anomaly_score: float = Field(..., ge=0, le=1, description="Raw anomaly score")
    threat_summary: str = Field(..., description="Human-readable threat summary")
    timestamp: str = Field(..., description="Scan timestamp")
    recommendation: str = Field(..., description="Security recommendation")


class DataCheckRequest(BaseModel):
    """Dark web exposure check request"""
    identifier: str = Field(..., min_length=32, max_length=64, description="Hashed email or username")
    
    class Config:
        json_schema_extra = {
            "example": {
                "identifier": "5d41402abc4b2a76b9719d911017c592"  # MD5 hash example
            }
        }


class DataCheckResponse(BaseModel):
    """Dark web exposure check response"""
    exposed: bool = Field(..., description="Whether data was found on dark web")
    breach_count: int = Field(..., ge=0, description="Number of breaches found")
    breaches: list[str] = Field(..., description="List of breach names")
    recommendation: str = Field(..., description="Security recommendation")


class RecommendationResponse(BaseModel):
    """Security recommendation response"""
    recommendation: str = Field(..., description="Security tip")
    timestamp: str = Field(..., description="Response timestamp")


# API Key authentication
async def verify_api_key(x_api_key: str = Header(...)):
    """
    Verify API key from request header
    
    Args:
        x_api_key: API key from X-API-Key header
        
    Raises:
        HTTPException: If API key is invalid
    """
    if x_api_key != API_KEY:
        logger.warning(f"Invalid API key attempt: {x_api_key[:10]}...")
        raise HTTPException(status_code=401, detail="Invalid API key")
    return x_api_key


@app.on_event("startup")
async def startup_event():
    """Initialize services on startup"""
    logger.info("Starting Threat Shield Pro API...")
    
    # Load or train ML model
    if not detector.load_model():
        logger.info("No trained model found. Training new model...")
        detector.train()
        detector.save_model()
        logger.info("Model training complete")
    else:
        logger.info("ML model loaded successfully")
    
    logger.info(f"API server ready at http://{API_HOST}:{API_PORT}")


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    logger.info("Shutting down Threat Shield Pro API...")


@app.get("/")
async def root():
    """Root endpoint - API status"""
    return {
        "service": "Threat Shield Pro API",
        "version": "1.0.0",
        "status": "operational",
        "timestamp": datetime.now().isoformat()
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    model_loaded = detector.model is not None
    
    return {
        "status": "healthy" if model_loaded else "degraded",
        "ml_model_loaded": model_loaded,
        "timestamp": datetime.now().isoformat()
    }


@app.post("/api/scan", response_model=ScanResponse, dependencies=[Depends(verify_api_key)])
async def scan_network(request: ScanRequest):
    """
    Analyze network activity for threats and anomalies
    
    Args:
        request: Network activity data
        
    Returns:
        Threat analysis results
    """
    logger.info(f"Scan request: {request.connections} connections")
    
    try:
        # Prepare data for ML model
        scan_data = {
            'connections': request.connections,
            'avg_packet_size': request.avg_packet_size,
            'protocols': request.protocols,
            'tcp_ratio': request.protocols.get('TCP', 0) / max(request.connections, 1),
            'udp_ratio': request.protocols.get('UDP', 0) / max(request.connections, 1),
        }
        
        # Get ML prediction
        is_anomaly, anomaly_score, ml_threat_score = detector.predict(scan_data)
        
        # Calculate comprehensive threat score
        threat_score = threat_intel.calculate_threat_score(
            anomaly_score=anomaly_score,
            connection_count=request.connections,
            has_malicious_ips=False  # Would check actual IPs in production
        )
        
        # Get threat summary and recommendation
        threat_summary = threat_intel.get_threat_summary(threat_score, is_anomaly)
        recommendation = threat_intel.get_recommendation(threat_score)
        
        response = ScanResponse(
            threat_score=threat_score,
            is_anomaly=is_anomaly,
            anomaly_score=round(anomaly_score, 3),
            threat_summary=threat_summary,
            timestamp=datetime.now().isoformat(),
            recommendation=recommendation
        )
        
        logger.info(f"Scan complete: threat_score={threat_score}, anomaly={is_anomaly}")
        return response
        
    except Exception as e:
        logger.error(f"Scan error: {e}")
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")


@app.get("/api/recommendation", response_model=RecommendationResponse, dependencies=[Depends(verify_api_key)])
async def get_recommendation():
    """
    Get a personalized security recommendation
    
    Returns:
        Security recommendation
    """
    logger.debug("Recommendation request")
    
    recommendation = threat_intel.get_recommendation()
    
    return RecommendationResponse(
        recommendation=recommendation,
        timestamp=datetime.now().isoformat()
    )


@app.post("/api/data_check", response_model=DataCheckResponse, dependencies=[Depends(verify_api_key)])
async def check_data_exposure(request: DataCheckRequest):
    """
    Check if user data has been exposed on the dark web
    
    Args:
        request: Hashed identifier to check
        
    Returns:
        Exposure status and breach details
    """
    logger.info(f"Data exposure check for identifier: {request.identifier[:16]}...")
    
    try:
        result = threat_intel.check_dark_web_exposure(request.identifier)
        
        return DataCheckResponse(
            exposed=result["exposed"],
            breach_count=result["breach_count"],
            breaches=result["breaches"],
            recommendation=result["recommendation"]
        )
        
    except Exception as e:
        logger.error(f"Data check error: {e}")
        raise HTTPException(status_code=500, detail=f"Data check failed: {str(e)}")


def start_server():
    """Start the API server"""
    logger.info(f"Starting server on {API_HOST}:{API_PORT}")
    uvicorn.run(
        "backend.main:app",
        host=API_HOST,
        port=API_PORT,
        log_level="info",
        reload=False  # Set to True for development
    )


if __name__ == "__main__":
    start_server()
