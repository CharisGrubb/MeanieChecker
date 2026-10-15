
import os, tempfile
from typing import Dict, Any
from fastapi import FastAPI, File, UploadFile, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

#Local Package, Malware Analysis
from src import PEFeatureExtractor, MalwareDetectorModel, VirusTotal, __version__


# Initialize FastAPI App
app = FastAPI(
    title="Meanie Checker",
    description="Check PE/DLL files for evil meanie malware things.",
    version=__version__,
)
    
    
# Enable CORS for web dashboards or external clients
app.add_middleware( #### ADJUST!!! #####
    CORSMiddleware,
    allow_origins=["*"],  # Adjust in production environments
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Allow self defined via environment variable or default to a local path
MODEL_PATH = os.getenv("MODEL_PATH", "models/malware_detector.joblib")
detector = MalwareDetectorModel(model_path=MODEL_PATH)
detector.load(MODEL_PATH)


# Response Schema Definitions
class AnalysisResponse(BaseModel):
    filename: str = Field(..., example="sample.exe")
    is_malware: bool = Field(..., example=True)
    risk_score: float = Field(..., example=0.924, description="Probability of file being malicious (0.0 to 1.0)")
    label: str = Field(..., example="Malicious")
    file_size_bytes: int = Field(..., example=512000)
    features_summary: Dict[str, Any] = Field(
        ...,
        example={
            "entropy_max": 7.64,
            "suspicious_import_count": 4,
            "number_of_sections": 5
        }
    )


class HealthResponse(BaseModel):
    status: str = Field(..., example="ok")
    model_loaded: bool = Field(..., example=True)
    version: str = Field(..., example=__version__)




@app.get("/health", response_model=HealthResponse, tags=["Health Check"])
async def health_check():
    """Returns API health status and model availability."""
    return HealthResponse(
        status="ok",
        model_loaded=(detector.model is not None),
        version=__version__
    )


@app.post("/scan", response_model=AnalysisResponse,  status_code=status.HTTP_200_OK,
    tags=["Malware Analysis", "SAST", "PE", "DLL", "Static Analysis"])
async def scan_file(file: UploadFile = File(...)):
    """
    Accepts a binary executable upload (.exe, .dll), extracts static features,
    and returns a risk score with prediction metadata.
    """
    # 1. Validation: Ensure model is ready
    if detector.model is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Detection model is not loaded on the server. Train and save a model first."
        )

    # 2. Validation: Quick check on file size or extension (Optional safeguard)
    if not file.filename.lower().endswith((".exe", ".dll", ".sys", ".scr")):
        # Note: In real threat hunting, malware often ignores extension rules,
        # but this serves as a good API sanity check. Can add alternate logic to check Magic Number
        pass

    # 3. Write uploaded stream to a temporary file for safe parsing
    # tempfile automatically handles cleanup after exiting the 'with' block
    try:
        suffix = os.path.splitext(file.filename)[1] or ".bin"
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp_file:
            content = await file.read()
            temp_file.write(content)
            temp_file_path = temp_file.name

        # 4. Extract PE features
        extractor = PEFeatureExtractor(temp_file_path)
        extracted_features = extractor.extract()

        # 5. Predict using loaded model
        prediction_result = detector.predict(extracted_features)

        # 6. Construct response payload
        response_data = AnalysisResponse(
            filename=file.filename,
            is_malware=prediction_result["is_malware"],
            risk_score=prediction_result["risk_score"],
            label=prediction_result["label"],
            file_size_bytes=len(content),
            features_summary={
                "entropy_max": extracted_features.get("entropy_max", 0.0),
                "entropy_mean": extracted_features.get("entropy_mean", 0.0),
                "suspicious_dll_count": extracted_features.get("suspicious_dll_count", 0),
                "suspicious_import_count": extracted_features.get("suspicious_import_count", 0),
                "number_of_sections": extracted_features.get("number_of_sections", 0)
            }
        )

        return response_data

    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error processing binary: {str(e)}"
        )
    finally:
        # Cleanup temporary file from disk
        if 'temp_file_path' in locals() and os.path.exists(temp_file_path):
            os.remove(temp_file_path)


# Entry point for running server directly via python
if __name__ == "__main__":
    from dotenv import load_dotenv
    import uvicorn
    
    #load .env file for environment variables
    load_dotenv()
    uvicorn.run("APIapp:app", host="0.0.0.0", port=8000, reload=True)