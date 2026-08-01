# MeanieChecker (🛡️ Static Malware Detector)

An end-to-end, machine learning-powered static analysis tool designed to inspect Windows Portable Executables (`.exe`, `.dll`) and flag malicious payloads without execution.

![Python Version](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Security-Static Analysis](https://img.shields.io/badge/security-static_analysis-red)

---

## 📌 Overview

This project implements a **Static Malware Detection Pipeline** that parses structural features from PE binary headers—such as section entropy, import tables, and header characteristics—and feeds them into a trained **Random Forest Classifier** to assign a real-time risk score.

Because analysis is strictly static, files can be safely evaluated in isolated environments without dangerous code execution.

---

## 🏗️ System Architecture

```text
[ Binary Sample (.exe / .dll) ]
             │
             ▼
[ PE Feature Extractor ] ────► Calculates Shannon Entropy & Parses Win32 APIs
             │
             ▼
[ Model Pipeline ] ─────────► Aligns Features & Computes Risk Probability
             │
             ▼
[ Output Interfaces ] ──────► CLI Terminal Report / FastAPI JSON Endpoint
