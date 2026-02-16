import argparse
import re
import secrets
import string
import sys

#    Settings and Constants 

# List of common and easily guessable passwords
# (In a real-world scenario, this list should be checked against a much larger database)
COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "qwerty", "111111", "123123",
    "admin", "password123", "1234", "london", "football", "master", "dragon",
    "america", "asdf", "welcome", "letmein"
}

def analyze_char_types(password):
    """Checks the character types contained in the password."""
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    return has_lower, has_upper, has_digit, has_symbol

def has_repeating_patterns(password):
    """Checks if the same character repeats 3 times in a row (e.g., aaa)."""
    return bool(re.search(r"(.)\1\1", password))

def has_keyboard_sequence(password):
    """Checks for keyboard or alphabetical sequences."""
    sequences = [
        "01234567890", 
        "abcdefghijklmnopqrstuvwxyz", 
        "qwertyuiop", # Standard QWERTY row
        "asdfghjkl", 
        "zxcvbnm"
    ]
    p_lower = password.lower()
    
    for seq in sequences:
        # Scan for sequences longer than 3 characters (e.g., abc, 123)
        for i in range(len(seq) - 2):
            chunk = seq[i:i+3]
            # Check both forward (abc) and reverse (cba)
            if chunk in p_lower or chunk[::-1] in p_lower:
                return True
    return False

def calculate_strength(password):
    """
    Analyzes the password, assigns a score (0-100), and provides recommendations.
    """
    feedback = []
    score = 0
    length = len(password)

    # 1. Length Score
    if length < 8:
        feedback.append("❌ Your password is too short. Use at least 8 (ideally 12+) characters.")
        score += 10
    elif length < 12:
        feedback.append(" Length is okay, but 12 characters or more is safer.")
        score += 30
    elif length < 16:
        score += 50 # Good length
    else:
        score += 65 # Excellent length

    # 2. Character Variety Score
    lower, upper, digit, symbol = analyze_char_types(password)
    variety_count = sum([lower, upper, digit, symbol])
    
    if not lower: feedback.append(" Don't forget to add lowercase letters.")
    if not upper: feedback.append(" Use uppercase letters to increase security.")
    if not digit: feedback.append(" Numbers make the password more complex.")
    if not symbol: feedback.append(" Symbols (!, @, #, ?) make guessing harder.")

    score += (variety_count * 10)

    # 3. Penalties and Warnings
    if password.lower() in COMMON_PASSWORDS:
        feedback.append(" This is a very common password! Please choose something more unique.")
        score -= 40
    
    if has_repeating_patterns(password):
        feedback.append(" Avoid repeating characters like 'aaa' or '111'.")
        score -= 10
        
    if has_keyboard_sequence(password):
        feedback.append(" Sequences like '123' or 'abc' are easy to guess.")
        score -= 15

    # Clamp the score between 0 and 100
    score = max(0, min(100, score))

    # 4. Determine Strength Level
    if score < 30: level = "Very Weak "
    elif score < 50: level = "Weak "
    elif score < 70: level = "Medium "
    elif score < 90: level = "Strong "
    else: level = "Very Strong "

    # If score is high and feedback list is empty, give a positive message
    if score > 85 and not feedback:
        feedback.append(" Looks great! Store this password in a password manager.")

    return score, level, feedback

def generate_strong_password(length=16):
    """Generates a secure, random password."""
    if length < 12:
        length = 12 # Minimum limit for security
        
    alphabet = string.ascii_letters + string.digits + string.punctuation
    
    # Ensure at least one of each type exists
    required_chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation)
    ]
    
    # Fill the rest randomly
    remaining_length = length - len(required_chars)
    rest_chars = [secrets.choice(alphabet) for _ in range(remaining_length)]
    
    password_list = required_chars + rest_chars
    
    # Shuffle characters to avoid predictable patterns
    secrets.SystemRandom().shuffle(password_list)
    
    return "".join(password_list)

def main():
    # CLI interface definitions
    parser = argparse.ArgumentParser(description=" Password Strength Analyzer & Generator")
    parser.add_argument("-p", "--password", help="Password to check (enclose in quotes).")
    parser.add_argument("--suggest", action="store_true", help="Generate a strong password suggestion.")
    parser.add_argument("--length", type=int, default=16, help="Length of the suggested password.")
    
    args = parser.parse_args()

    print("\n" + "="*40)
    print("       PASSWORD SECURITY ASSISTANT")
    print("="*40 + "\n")

    # Scenario 1: Request Password Suggestion
    if args.suggest:
        print(f"A strong {args.length}-character password has been generated for you:")
        print(f"\n   >>  {generate_strong_password(args.length)}  <<\n")
        print("Note: Save this password in a secure place (e.g., Password Manager).")
        return

    # Scenario 2: Password Analysis
    password = args.password
    if not password:
        # If not provided as a parameter, ask the user
        try:
            password = input("Enter password to analyze: ").strip()
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
            sys.exit()

    if not password:
        print("❌ Cannot analyze an empty password.")
        return

    score, level, feedback = calculate_strength(password)

    # Print Results
    print(f"\n Analysis Result:")
    print(f"------------------")
    print(f"Strength Level : {level}")
    print(f"Score          : {score}/100")
    
    print("\n Recommendations:")
    if not feedback:
        print("- No issues found.")
    else:
        for item in feedback:
            print(f"  {item}")
            
    print("\n" + "="*40 + "\n")

if __name__ == "__main__":
    main()