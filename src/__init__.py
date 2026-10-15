"""
Static Malware Detector Core Package
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

"""

from src.extractor import PEFeatureExtractor, calculate_entropy
from src.model import MalwareDetectorModel

__version__ = "0.0.0"

# Define public API for cleanly controlled imports
__all__ = [
    "PEFeatureExtractor",
    "MalwareDetectorModel",
    "calculate_entropy",
    "VirusTotal",
    "__version__",
]