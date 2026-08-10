## Testing Results and Analysis

This folder is designed to show screenshots and results, as well as discuss: 

1. ![WinSCP-6.5.6-Setup.exe shows 66% Malicious]("results\photos\WinSCP check_2026_08_10.png")
    *Explanation*: This is early on the process of testing. The ML model has not been trained or started, this is simply looking statically for specific Windows API Imports, the amount of sections in the PE file, and the Entropy. With further tuning and logic added, this will be dialed in further. 