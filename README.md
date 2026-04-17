# AI-Based Intrusion Detection System (IDS)

## Tech Stack
- **Backend**: Python Flask
- **ML**: Scikit-learn (Isolation Forest)
- **Frontend**: HTML/CSS/JS (dark terminal dashboard)
- **AWS**: boto3 (SNS, S3, CloudWatch) — simulated by default

## Project Structure
```
ids_project/
├── app.py              # Flask app + background monitor thread
├── ml_model.py         # Isolation Forest anomaly detection
├── log_generator.py    # Simulated login log generator
├── aws_services.py     # SNS/S3/CloudWatch integration
├── requirements.txt
├── templates/index.html
├── static/style.css
└── static/script.js
```

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the app
```bash
python app.py
```

### 3. Open browser
```
http://localhost:5000
```

## AWS Integration (Optional)

To enable real AWS services, set environment variables:

```bash
export AWS_ENABLED=true
export AWS_REGION=us-east-1
export SNS_TOPIC_ARN=arn:aws:sns:us-east-1:123456789:ids-alerts
export S3_BUCKET=your-ids-logs-bucket

# Configure AWS credentials
aws configure
```

## API Endpoints
| Endpoint | Description |
|---|---|
| `GET /api/logs` | Last 50 login events |
| `GET /api/alerts` | Last 20 threat alerts |
| `GET /api/stats` | Event counts by threat level |

## Threat Levels
| Level | Anomaly Score | Description |
|---|---|---|
| Normal | ≥ -0.05 | Regular login activity |
| Suspicious | -0.15 to -0.05 | Unusual patterns detected |
| High Risk | < -0.15 | Active threat indicators |

## AWS Architecture (Production)
```
Login Events → CloudWatch Logs → Lambda (ml_model) → SNS Alert → Email/Slack
                                                     → S3 (log archive)
```
