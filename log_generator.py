import random
import datetime

LOCATIONS = ["New York", "London", "Mumbai", "Tokyo", "Sydney", "Berlin", "Toronto", "Lagos"]
SUSPICIOUS_LOCATIONS = ["Unknown", "Tor Exit Node", "Blocked Region", "Proxy Server"]

def random_ip(suspicious=False):
    if suspicious:
        return f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    return f"192.168.{random.randint(1,5)}.{random.randint(1,254)}"

def generate_logs(count=5):
    logs = []
    now = datetime.datetime.utcnow()
    for _ in range(count):
        is_attack = random.random() < 0.25
        is_high_risk = random.random() < 0.10

        if is_high_risk:
            hour = random.randint(1, 4)
            failed = random.randint(15, 40)
            location = random.choice(SUSPICIOUS_LOCATIONS)
            known = False
        elif is_attack:
            hour = random.randint(0, 5)
            failed = random.randint(5, 15)
            location = random.choice(SUSPICIOUS_LOCATIONS + LOCATIONS)
            known = False
        else:
            hour = random.randint(8, 18)
            failed = random.randint(0, 2)
            location = random.choice(LOCATIONS)
            known = True

        ts = now.replace(hour=hour, minute=random.randint(0, 59), second=random.randint(0, 59))
        logs.append({
            "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
            "ip": random_ip(suspicious=not known),
            "failed_attempts": failed,
            "location": location,
            "hour": hour,
            "known_location": known,
            "user": f"user_{random.randint(100, 999)}"
        })
    return logs

def get_recent_logs(n=20):
    return generate_logs(count=n)
