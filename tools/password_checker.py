import re
import hashlib
import string
from datetime import datetime

class PasswordChecker:
    """Password strength analyzer for security education"""
    
    def __init__(self):
        self.common_passwords = [
            'password', '123456', 'password123', 'admin', 'qwerty',
            'letmein', 'welcome', 'monkey', '1234567890', 'abc123',
            'Password1', 'password1', '12345678', 'welcome123'
        ]
        
        self.patterns = {
            'sequential': [
                'abcdef', 'qwerty', 'asdfgh', 'zxcvbn', '123456',
                'uvwxyz', 'ghijkl', 'mnopqr', 'stuvwx'
            ],
            'repeated': r'(.)\1{2,}',  # 3 or more repeated characters
            'keyboard': [
                'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890',
                'qazwsxedc', 'rfvtgbyhn', 'ujmik', 'pol'
            ]
        }
    
    def check_strength(self, password):
        """Analyze password strength"""
        if not password:
            return {
                'score': 0,
                'strength': 'Very Weak',
                'feedback': ['Password cannot be empty'],
                'requirements': self.get_requirements(),
                'entropy': 0
            }
        
        feedback = []
        score = 0
        
        # Length check
        length_score, length_feedback = self.check_length(password)
        score += length_score
        feedback.extend(length_feedback)
        
        # Character variety
        variety_score, variety_feedback = self.check_character_variety(password)
        score += variety_score
        feedback.extend(variety_feedback)
        
        # Common passwords
        common_score, common_feedback = self.check_common_passwords(password)
        score += common_score
        feedback.extend(common_feedback)
        
        # Patterns
        pattern_score, pattern_feedback = self.check_patterns(password)
        score += pattern_score
        feedback.extend(pattern_feedback)
        
        # Calculate entropy
        entropy = self.calculate_entropy(password)
        
        # Determine strength level
        strength = self.get_strength_level(score)
        
        return {
            'score': score,
            'strength': strength,
            'feedback': feedback,
            'requirements': self.get_requirements(),
            'entropy': round(entropy, 2),
            'length': len(password),
            'has_lowercase': bool(re.search(r'[a-z]', password)),
            'has_uppercase': bool(re.search(r'[A-Z]', password)),
            'has_numbers': bool(re.search(r'\d', password)),
            'has_symbols': bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
        }
    
    def check_length(self, password):
        """Check password length"""
        length = len(password)
        if length < 6:
            return 0, ['Password is too short (minimum 6 characters)']
        elif length < 8:
            return 10, ['Password should be at least 8 characters long']
        elif length < 12:
            return 20, []
        elif length < 16:
            return 25, ['Good length!']
        else:
            return 30, ['Excellent length!']
    
    def check_character_variety(self, password):
        """Check character variety"""
        score = 0
        feedback = []
        
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_symbol = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
        
        if has_lower:
            score += 5
        else:
            feedback.append('Add lowercase letters')
        
        if has_upper:
            score += 5
        else:
            feedback.append('Add uppercase letters')
        
        if has_digit:
            score += 5
        else:
            feedback.append('Add numbers')
        
        if has_symbol:
            score += 10
        else:
            feedback.append('Add special symbols (!@#$%^&*)')
        
        variety_count = sum([has_lower, has_upper, has_digit, has_symbol])
        if variety_count >= 3:
            score += 5
            if variety_count == 4:
                score += 5
                feedback.append('Great character variety!')
        
        return score, feedback
    
    def check_common_passwords(self, password):
        """Check against common passwords"""
        lower_password = password.lower()
        
        if lower_password in [p.lower() for p in self.common_passwords]:
            return -20, ['This is a very common password']
        
        # Check if password contains common words
        for common in self.common_passwords:
            if common.lower() in lower_password:
                return -10, [f'Contains common word: {common}']
        
        return 0, []
    
    def check_patterns(self, password):
        """Check for patterns and sequences"""
        score = 0
        feedback = []
        
        lower_password = password.lower()
        
        # Check for repeated characters
        if re.search(self.patterns['repeated'], password):
            score -= 10
            feedback.append('Avoid repeated characters (aaa, 111)')
        
        # Check for sequential patterns
        for pattern in self.patterns['sequential']:
            if pattern in lower_password or pattern[::-1] in lower_password:
                score -= 15
                feedback.append('Avoid sequential patterns (abc, 123)')
                break
        
        # Check for keyboard patterns
        for pattern in self.patterns['keyboard']:
            if pattern in lower_password or pattern[::-1] in lower_password:
                score -= 10
                feedback.append('Avoid keyboard patterns (qwerty, asdf)')
                break
        
        # Check for dates
        if re.search(r'\d{4}', password):  # 4 consecutive digits (likely year)
            score -= 5
            feedback.append('Avoid using years or dates')
        
        return score, feedback
    
    def calculate_entropy(self, password):
        """Calculate password entropy"""
        charset_size = 0
        
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'\d', password):
            charset_size += 10
        if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            charset_size += 20
        
        if charset_size == 0:
            return 0
        
        import math
        entropy = len(password) * math.log2(charset_size)
        return entropy
    
    def get_strength_level(self, score):
        """Determine strength level based on score"""
        if score < 0:
            return 'Very Weak'
        elif score < 20:
            return 'Weak'
        elif score < 40:
            return 'Fair'
        elif score < 60:
            return 'Good'
        elif score < 80:
            return 'Strong'
        else:
            return 'Very Strong'
    
    def get_requirements(self):
        """Get password requirements"""
        return {
            'min_length': 8,
            'recommended_length': 12,
            'requires_lowercase': True,
            'requires_uppercase': True,
            'requires_numbers': True,
            'requires_symbols': True,
            'avoid_common': True,
            'avoid_patterns': True
        }
    
    def generate_strong_password(self, length=12):
        """Generate a strong password"""
        import random
        
        lowercase = string.ascii_lowercase
        uppercase = string.ascii_uppercase
        digits = string.digits
        symbols = '!@#$%^&*(),.?":{}|<>'
        
        # Ensure at least one character from each category
        password = [
            random.choice(lowercase),
            random.choice(uppercase),
            random.choice(digits),
            random.choice(symbols)
        ]
        
        # Fill the rest randomly
        all_chars = lowercase + uppercase + digits + symbols
        for _ in range(length - 4):
            password.append(random.choice(all_chars))
        
        # Shuffle the password
        random.shuffle(password)
        
        return ''.join(password)