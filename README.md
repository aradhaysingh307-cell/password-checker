# Password Strength Checker

A command-line tool that analyses password strength and explains why a password is weak or strong.

## Usage
python password_checker.py <password>

## Example
python password_checker.py hello123
python password_checker.py "MyP@ssw0rd#2024"

## What it checks
- Length (minimum 8, recommended 12+)
- Complexity (uppercase, lowercase, numbers, special characters)
- Common passwords (checks against known weak passwords)
- Repeated characters

## Relevance
Weak passwords are one of the most exploited attack vectors in cybersecurity.
