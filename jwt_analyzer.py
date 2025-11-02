import json
import jwt
from datetime import datetime

class JWTAnalyzer:
    def __init__(self):
        self.common_secrets = ['secret', 'password', 'key', 'jwtsecret']
    
    def analyze_jwt(self, token):
        analysis = {
            'token': token,
            'header': {},
            'payload': {},
            'vulnerabilities': [],
            'recommendations': []
        }
        
        try:
            header = jwt.get_unverified_header(token)
            payload = jwt.decode(token, options={"verify_signature": False})
            
            analysis['header'] = header
            analysis['payload'] = payload
            
            if header.get('alg') == 'none':
                analysis['vulnerabilities'].append('Algorithm "none" vulnerability')
            
            if 'exp' in payload:
                exp_time = datetime.fromtimestamp(payload['exp'])
                if exp_time < datetime.now():
                    analysis['vulnerabilities'].append('Token has expired')
                    
        except Exception as e:
            analysis['error'] = str(e)
        
        return analysis

# Demo
if __name__ == "__main__":
    analyzer = JWTAnalyzer()
    sample_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    result = analyzer.analyze_jwt(sample_jwt)
    print("JWT Analysis Result:")
    print(json.dumps(result, indent=2))