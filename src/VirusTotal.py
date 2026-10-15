import vt,os

# Replace with your actual VirusTotal API key
API_KEY = os.getenv("VT_API_KEY", "YOUR_VIRUSTOTAL_API_KEY_HERE")


def check_ioc( ioc_type, ioc_value):
    """
    Queries VirusTotal for an IOC and prints its detection statistics.
    ioc_type can be: 'files', 'ip_addresses', or 'domains'
    """
    try:
        client = vt.Client(API_KEY)
        # Fetch the object from the respective endpoint
        obj = client.get_object(f"/{ioc_type}/{ioc_value}")
        
        # Extract analysis stats
        stats = obj.last_analysis_stats
        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        undetected = stats.get('undetected', 0)
        
        print(f"[{ioc_type.upper()}] {ioc_value}")
        print(f" └── Detections: {malicious} Malicious | {suspicious} Suspicious | {undetected} Undetected")
        
    except vt.APIError as e:
        if e.code == "NotFoundError":
            print(f"[{ioc_type.upper()}] {ioc_value} -> Not found in VirusTotal database.")
        else:
            print(f"Error checking {ioc_value}: {e}")


def scan_url( url):
    """
    Submits a URL to VirusTotal for scanning and prints the analysis results.
    """
    try:
        client = vt.Client(API_KEY)
        # Submit the URL for analysis
        analysis = client.scan_url(url)
        print(analysis)
        # Wait for the analysis to complete (optional, can be async)
        analysis_result = client.get_object(f"/analyses/{analysis.id}")
        print(analysis_result)
        stats = analysis_result.stats
        print(f"\nResults for {url}:")
        print(f" └── {stats.get('malicious', 0)} vendors flagged this URL as malicious.")
    except vt.APIError as e:
        print(f"Error scanning URL {url}: {e}")