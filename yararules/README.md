# YARA Rules for Link Scanner

This directory contains YARA rules for detecting various types of threats in downloaded files and web content.

## Rule Categories

### 1. `basic.yar`
- Archive file signatures (ZIP, RAR, 7Z, TAR, GZ)

### 2. `malware.yar`
- PE executables (Windows)
- ELF executables (Linux)
- Suspicious scripts (PowerShell, VBS, BAT, PS1)

### 3. `phishing.yar`
- Phishing keywords and urgency patterns
- Suspicious form fields (SSN, credit card, PIN)
- Brand impersonation (Microsoft, PayPal, Amazon, etc.)

### 4. `javascript.yar`
- Obfuscated JavaScript detection
- Cryptocurrency miners
- Data exfiltration patterns
- Suspicious event handlers
- Keylogger patterns

### 5. `obfuscation.yar`
- Base64 encoded strings
- Hex encoded strings
- Unicode escape sequences
- Packed/compressed code

### 6. `network.yar`
- IP address tracking/leakage
- Suspicious domain patterns
- External resource loading

### 7. `exploit.yar`
- SQL injection patterns
- XSS (Cross-Site Scripting) patterns
- Command injection
- Path traversal

## Usage

These rules are automatically loaded by the YaraScanner class in `app/analysis/yara_scanner.py`. All `.yar` files in this directory are compiled and used for scanning downloaded files.

## Adding New Rules

1. Create a new `.yar` file in this directory
2. Follow YARA rule syntax
3. Include metadata (description, author, severity)
4. Rules will be automatically loaded on next scan

## Rule Severity Levels

- **high**: Critical threats (malware, exploits, data exfiltration)
- **medium**: Suspicious patterns (obfuscation, phishing indicators)
- **low**: Potential issues (encoded strings, suspicious domains)

## Testing Rules

To test YARA rules manually:
```bash
yara -r yararules/ your_file_to_test
```

