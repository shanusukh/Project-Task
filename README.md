# Python Security Mini Project

This is my mini security project made using Python command-line tools.
It has 3 parts:
1. Login/Auth system
2. SIEM-style suspicious IP detector
3. Malware scanner with basic forensics

## Requirements

- Python 3.12+
- Install package:

```bash
pip install Pillow
```

## Project Files

- `task1_secure_auth.py` - Secure login and registration
- `task2_siem_lite.py` - Detect suspicious IPs from logs/CSV
- `task3_malware_analyzer.py` - Scan files for bad hashes and quarantine
- `sample_auth.log` - Sample auth log for task 2
- `sample_traffic.csv` - Sample network traffic CSV for task 2

Generated files after running:
- `credentials.json`
- `malicious_ips.json`
- `scan_report.json`
- `QUARANTINE_VAULT/`

## Task 1: Secure Authentication

File: `task1_secure_auth.py`

### What it does

- Lets user register and login
- Saves credentials in `credentials.json`
- Uses SHA-256 hashing
- Uses random salt for each user
- Adds 2-second delay only for failed logins

### Password rules

- Minimum 12 characters
- Must include at least 1 number
- Must include at least 1 special symbol

### Run

```bash
python task1_secure_auth.py
```

## Task 2: SIEM Lite

File: `task2_siem_lite.py`

### What it does

- Reads Linux auth log OR network CSV
- Finds IPs with too many suspicious events
- Uses threshold value from command line
- Saves suspicious IP list to JSON (`malicious_ips.json`)

### Run

```bash
python task2_siem_lite.py sample_auth.log 5
python task2_siem_lite.py sample_traffic.csv 2000 --csv
```

## Task 3: Malware Analyzer

File: `task3_malware_analyzer.py`

### What it does

- Calculates SHA-256 hash of files
- Matches hash with known bad signatures
- Moves matched file to `QUARANTINE_VAULT`
- Scans folder recursively
- Reads EXIF/GPS metadata from image files (if Pillow installed)
- Saves report to `scan_report.json`

### Run

```bash
python task3_malware_analyzer.py clean_file.txt
python task3_malware_analyzer.py .
```

## Note

This project is for learning/demo purpose. In real-world security tools, we should use larger signature databases, better logging, and safer production workflows.
