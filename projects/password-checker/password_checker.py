#!/usr/bin/env python3
"""
Educational password strength checker.

Evaluates a password against simple strength rules. For learning purposes only.
"""

import re

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123",
    "password1", "admin", "welcome", "monkey", "dragon",
}


def check_strength(password: str) -> dict:
    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
        feedback.append("✅ Good length (12+ characters)")
    elif len(password) >= 8:
        score += 1
        feedback.append("⚠️  Acceptable length, but consider 12+")
    else:
        feedback.append("❌ Too short — use at least 12 characters")

    if re.search(r"[a-z]", password) and re.search(r"[A-Z]", password):
        score += 1
        feedback.append("✅ Mix of uppercase and lowercase")
    else:
        feedback.append("❌ Add both uppercase and lowercase letters")

    if re.search(r"\d", password):
        score += 1
        feedback.append("✅ Contains numbers")
    else:
        feedback.append("❌ Add numbers")

    if re.search(r"[^a-zA-Z0-9]", password):
        score += 1
        feedback.append("✅ Contains special characters")
    else:
        feedback.append("❌ Add special characters (e.g., !@#$%^&*)")

    if password.lower() in COMMON_PASSWORDS:
        score -= 2
        feedback.append("❌ This is a commonly used password")

    if re.search(r"(.)\1{2,}", password):
        score -= 1
        feedback.append("⚠️  Avoid repeated characters (e.g., aaa, 111)")

    score = max(0, min(5, score))
    return {"score": score, "feedback": feedback}


def label(score: int) -> str:
    return {
        0: "Very Weak",
        1: "Weak",
        2: "Fair",
        3: "Good",
        4: "Strong",
        5: "Very Strong",
    }.get(score, "Unknown")


def main() -> None:
    password = input("Enter a password to check: ").strip()
    result = check_strength(password)

    print(f"\nStrength: {label(result['score'])} ({result['score']}/5)")
    print("-" * 40)
    for line in result["feedback"]:
        print(" ", line)


if __name__ == "__main__":
    main()
