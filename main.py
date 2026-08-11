

################################ CLI IMPLEMENTATION OPTION #######################

from pathlib import Path
from typing import Optional
import pandas as pd
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
import json, typer

# Clean imports from the src package
from src import MalwareDetectorModel, PEFeatureExtractor, __version__

# Initialize CLI app and rich console for terminal UI
app = typer.Typer(
    name="Meanie Checker👀 - Malware Detector CLI",
    help="⚡ML-powered static malware analysis tool for Windows PE files.",
    add_completion=False,
)
console = Console()

def main():
    print("Hellow World!")
def version_callback(value: bool):
    """Displays version info and exits."""
    if value:
        console.print(f"[bold cyan]Static Malware Detector[/bold cyan] v{__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: Optional[bool] = typer.Option(
        None, "--version", "-v", callback=version_callback, is_eager=True, help="Show version."
    )
):
    """Static Malware Detector CLI Interface."""
    pass


@app.command(name="analyze")
def analyze_file(
    file_path: Path = typer.Option(
        ..., "--file", "-f", help="Path to the executable file (.exe, .dll) to scan.", exists=True
    ),
    model_path: Path = typer.Option(
        Path("models/malware_detector.joblib"), "--model", "-m", help="Path to serialized model artifact."
    ),
    json_output: bool = typer.Option(
        False, "--json", "-j", help="Output raw prediction result as JSON."
    ),
):
    """
    🔍 Run static feature extraction and ML risk scoring on a single binary.
    """
    if not model_path.exists():
        console.print(f"[bold red]Error:[/bold red] Model file not found at '{model_path}'.")
        console.print("[yellow]Train a model first using:[/yellow] python main.py train --data <path_to_csv>")
        raise typer.Exit(code=1)

    # 1. Load Model
    detector = MalwareDetectorModel(model_path=str(model_path))
    try:
        detector.load()
    except Exception as e:
        console.print(f"[bold red]Failed to load model:[/bold red] {e}")
        raise typer.Exit(code=1)

    # 2. Extract Features
    with console.status("[bold green]Extracting PE features...[/bold green]"):
        extractor = PEFeatureExtractor(str(file_path))
        features = extractor.extract()

    # 3. Perform Inference
    with console.status("[bold green]Running ML inference...[/bold green]"):
        result = detector.predict(features)

    # 4. Output Results
    if json_output:
        # Machine-readable JSON output
        output_payload = {
            "file": str(file_path),
            "prediction": result,
            "features_summary": {
                "entropy_max": features.get("entropy_max", 0.0),
                "entropy_mean": features.get("entropy_mean", 0.0),
                "suspicious_dll_count": features.get("suspicious_dll_count", 0),
                "suspicious_import_count": features.get("suspicious_import_count", 0),
                "number_of_sections": features.get("number_of_sections", 0),
            },
        }
        console.print(json.dumps(output_payload, indent=2))
    else:
        # Rich Terminal UI
        is_malicious = result["is_malware"]
        status_color = "bold red" if is_malicious else "bold green"
        status_text = "🚨 MALICIOUS DETECTED" if is_malicious else "✅ BENIGN / SAFE"

        # Risk Banner
        panel = Panel(
            f"[{status_color}]{status_text}[/{status_color}]\n"
            f"Risk Score: [bold]{result['risk_score'] * 100:.1f}%[/bold]",
            title=f"Analysis Summary: {file_path.name}",
            border_style="red" if is_malicious else "green",
        )
        console.print(panel)

        # Detailed Indicators Table
        table = Table(title="Extracted Feature Highlights")
        table.add_column("Indicator", style="cyan")
        table.add_column("Value", style="magenta")
        table.add_column("Threat Context", style="dim")

        table.add_row(
            "Max Section Entropy",
            str(features.get("entropy_max", "N/A")),
            "> 7.0 suggests encryption or packing"
        )
        table.add_row(
            "Suspicious API Imports",
            str(features.get("suspicious_import_count", "N/A")),
            "Calls to high-risk Win32 APIs"
        )
        table.add_row(
            "Suspicious DLLs",
            str(features.get("suspicious_dll_count", "N/A")),
            "DLLs associated with malicious behavior"
        )
        table.add_row(
            "Section Count",
            str(features.get("number_of_sections", "N/A")),
            "Unusual counts may signal obfuscation"
        )
        table.add_row(
            "File Size",
            f"{features.get('file_size', 0) / 1024:.2f} KB",
            "Raw binary disk size"
        )

        console.print(table)


@app.command(name="train")
def train_model(
    data_path: Path = typer.Option(
        ..., "--data", "-d", help="Path to pre-extracted CSV dataset for training.", exists=True
    ),
    out_path: Path = typer.Option(
        Path("models/malware_detector.joblib"), "--out", "-o", help="Save destination for model artifact."
    ),
):
    """
    🧠 Train a Random Forest classifier on a tabular PE feature dataset.
    """
    console.print(f"[bold cyan]Loading dataset from:[/bold cyan] {data_path}")
    try:
        df = pd.read_csv(data_path)
    except Exception as e:
        console.print(f"[bold red]Failed to read dataset:[/bold red] {e}")
        raise typer.Exit(code=1)

    if "label" not in df.columns:
        console.print("[bold red]Error:[/bold red] Dataset CSV must contain a 'label' column (0=benign, 1=malware).")
        raise typer.Exit(code=1)

    detector = MalwareDetectorModel(model_path=str(out_path))

    with console.status("[bold green]Training model...[/bold green]"):
        metrics = detector.train(df, label_column="label")

    saved_location = detector.save()

    # Display Metrics Summary Table
    console.print(f"\n[bold green]Model successfully trained and saved to:[/bold green] {saved_location}\n")
    
    table = Table(title="Evaluation Metrics (Test Set)")
    table.add_column("Metric", style="cyan")
    table.add_column("Score", style="bold green")

    for metric_name, value in metrics.items():
        if metric_name != "confusion_matrix":
            table.add_row(metric_name.replace("_", " ").title(), str(value))

    console.print(table)


if __name__ == "__main__":
    app()

