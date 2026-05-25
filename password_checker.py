import re
import sys

# A small list of common/terrible passwords to check against
COMMON_PASSWORDS = [
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "abc123", "monkey", "1234567890", "iloveyou",
    "welcome", "login", "passw0rd", "master", "hello"
]


def check_length(password):
    """Passwords under 8 chars are trivially brute-forced."""
    if len(password) < 8:
        return False, "Too short — minimum 8 characters"
    elif len(password) < 12:
        return True, "Length OK but 12+ is stronger"
    return True, "Good length"


def check_complexity(password):
    """Check for uppercase, lowercase, digits, special chars."""
    issues = []
    if not re.search(r'[A-Z]', password):
        issues.append("No uppercase letters")
    if not re.search(r'[a-z]', password):
        issues.append("No lowercase letters")
    if not re.search(r'[0-9]', password):
        issues.append("No numbers")
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        issues.append("No special characters (!@#$ etc)")
    return issues


def check_common(password):
    """Flag passwords that appear on every hacker's wordlist."""
    if password.lower() in COMMON_PASSWORDS:
        return True
    return False


def check_repetition(password):
    """Catch lazy patterns like 'aaaaaa' or '123123'."""
    if re.search(r'(.)\1{3,}', password):
        return True  # same char repeated 4+ times
    return False


def analyse(password):
    score = 0
    print(f"\nAnalysing: {password}")
    print("-" * 40)

    # Length check
    ok, msg = check_length(password)
    print(f"  [{'OK' if ok else 'WEAK'}] {msg}")
    if ok: score += 2

    # Complexity check
    issues = check_complexity(password)
    if not issues:
        print("  [OK]   Has uppercase, lowercase, numbers, special chars")
        score += 4
    else:
        for issue in issues:
            print(f"  [WEAK] {issue}")
        score += (4 - len(issues))

    # Common password check
    if check_common(password):
        print("  [WEAK] This password is on every hacker's wordlist")
    else:
        print("  [OK]   Not a commonly known password")
        score += 2

    # Repetition check
    if check_repetition(password):
        print("  [WEAK] Repeated characters detected")
    else:
        print("  [OK]   No obvious repetition")
        score += 2

    # Final verdict
    print(f"\n  Strength: {score}/10")
    if score <= 4:
        print("  Verdict: WEAK — do not use this")
    elif score <= 7:
        print("  Verdict: MODERATE — could be better")
    else:
        print("  Verdict: STRONG — good password")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python password_checker.py <password>")
        sys.exit(1)
    analyse(sys.argv[1])
