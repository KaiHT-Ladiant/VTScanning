# VirusTotal GUI Uploader

VirusTotal GUI Uploader is a Python Tkinter application for uploading files to VirusTotal, waiting for analysis completion, and saving the scan results as both TXT and HTML reports.

## Features

- Upload files from a selected input directory to VirusTotal.
- Optionally scan files recursively from subdirectories.
- Filter target files by extension, such as `.jsp`, `.jspx`, `.exe`, or `.dll`.
- Reuse existing VirusTotal reports when a file hash is already known.
- Save readable HTML reports with summary statistics, detection engines, and raw JSON.
- Save lightweight TXT reports for quick review.
- Generate a `summary.txt` file for all processed files.
- Support VirusTotal large file upload URLs.
- Optionally use the Private Scanning upload URL when the account license supports it.

## Requirements

- Python 3.9 or later
- VirusTotal API key
- Python packages:
  - `requests` (automatically installed at startup if missing)

Tkinter is also required. It is included with many Python installations, but on some Linux distributions it may need to be installed separately.

## Installation

The application automatically attempts to install the `requests` package when it is missing from the current Python environment.

You can also install it manually:

```bash
pip install requests
```

On Ubuntu or Debian-based systems, install Tkinter if it is missing:

```bash
sudo apt-get install python3-tk
```

## Usage

Run the application:

```bash
python3 vt_gui_uploader.py
```

In the GUI:

1. Enter your VirusTotal API key.
2. Select the source file root directory.
3. Select the result output root directory.
4. Optionally enter extension filters, separated by spaces.
5. Configure the polling interval and maximum wait time.
6. Choose whether to include subfolders.
7. Click `Run`.

## Output Directory Structure

Results are saved under the selected output root directory. For each scanned file, the application creates a folder based on the file's immediate parent directory name.

Example:

```text
Source file:
  /home/user/samples/1.Web/sample.jsp

Output root:
  /home/user/vt_results

Generated files:
  /home/user/vt_results/1.Web/sample.txt
  /home/user/vt_results/1.Web/sample.html
  /home/user/vt_results/summary.txt
```

The `summary.txt` file is saved directly under the output root directory.

## TXT Report Content

The TXT report includes:

- File name
- SHA-256 hash
- VirusTotal URL
- Detection summary
- Malicious or suspicious engine results

## HTML Report Content

The HTML report includes:

- File name and SHA-256 hash
- VirusTotal page link
- Detection summary
- Malicious or suspicious engine table
- Raw VirusTotal JSON response

## Notes

- The application records only the file name in each TXT report, not the full source file path.
- If different source paths contain files with the same file name under folders with the same parent folder name, output files may be overwritten.
- Private Scanning requires a VirusTotal license that supports the private upload endpoint.

## License

No license has been specified yet.
