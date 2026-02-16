# Password Strength Checker (CLI)

A Python CLI tool that evaluates password strength and provides feedback.
It can also generate a strong password suggestion.

## Features
- Score (0–100) + level (Very Weak → Very Strong)
- Checks length and character variety (lower/upper/digit/symbol)
- Detects common passwords + repeats/sequences
- Optional strong password generator

## Usage
```bash
python3 main.py
python3 main.py -p "MyP@ssw0rd123"
python3 main.py --suggest --length 18
