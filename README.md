# 📧 Email Spoofing Detection Tool (Python)

This project is a simple **Email Spoofing Detection Tool** written in Python.  
It analyzes email headers and checks **SPF**, **DKIM**, and **DMARC** to determine if an email is likely spoofed.

⚡ Unlike Wireshark or packet-level sniffing tools, this script works directly on email headers (`.eml` files or pasted raw emails).  

---

## 🚀 Features
- Extracts key email headers (`From`, `Reply-To`, `Return-Path`).
- Detects **mismatches** between headers (common spoofing indicator).
- Validates:
  - ✅ **SPF** (Sender Policy Framework)  
  - ✅ **DKIM** (DomainKeys Identified Mail)  
  - ✅ **DMARC** (Domain-based Message Authentication, Reporting & Conformance)  
- Outputs a **clear verdict**: Legitimate or Likely Spoofed.

---

## 📦 Installation

### 1. Clone the repository
```bash
git clone https://github.com/your-username/email-spoof-detection.git
cd email-spoof-detection

