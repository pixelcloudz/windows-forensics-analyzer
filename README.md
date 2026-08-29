# windows-forensics-analyzer
Automated Windows forensic analysis tool written in Bash, featuring file carving, network artifact extraction, memory analysis with Volatility 2/3, evidence hashing, and automated reporting.
Automated Windows forensic analysis tool written in Bash.

ANALYZER combines multiple forensic utilities into a single workflow for
initial analysis of forensic images and Windows memory dumps.

## Features

- MD5 and SHA256 evidence integrity verification
- Automatic forensic toolkit verification
- Automated case workspace creation
- File carving with Foremost
- Embedded file extraction with Binwalk
- Feature extraction with Bulk Extractor
- Network artifact extraction
- Human-readable and sensitive-data discovery
- Windows memory analysis
- Volatility 3 support with Volatility 2 fallback
- Process and network connection extraction
- Windows Registry analysis
- Automatic forensic report generation
- ZIP packaging of investigation results

## Forensic Tools

ANALYZER integrates:

- Foremost
- Binwalk
- Bulk Extractor
- GNU Strings
- Volatility 2
- Volatility 3

## Usage

Make the script executable:

```bash
chmod +x analyzer.sh
Run it with root privileges

ANALYZER will prompt for the full path of the forensic image:

Enter the full path of the image/file to analyze:

The analysis then runs automatically.

Output

A separate case directory is created for each investigation:

Analyzer_Case_<evidence>_<timestamp>/
├── carved_data/
├── human_readable/
├── memory_analysis/
├── network_traffic/
├── analyzer.log
└── report.txt

The complete case directory is also packaged into a ZIP archive for handoff.

Memory Analysis

When a memory image is detected, ANALYZER attempts analysis with
Volatility 3 first.

If Volatility 3 cannot identify an older Windows image and Volatility 2
is available, the script automatically falls back to Volatility 2.

Memory analysis includes:

OS/profile information
Running processes
Network connections
Registry hive information
Windows version registry data
Evidence Handling

ANALYZER calculates MD5 and SHA256 hashes of the supplied evidence before
analysis to document evidence integrity.

Potential credential material discovered during analysis is marked as
sensitive in the generated report.

Project developed as part of the NX212 Cyber Security program@JohnBryce Training Course
