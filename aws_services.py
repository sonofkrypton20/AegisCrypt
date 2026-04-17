import json
import os
import datetime
import sys

def safe_print(text):
    """Print safely on Windows consoles that can't handle non-ASCII chars."""
    try:
        print(text)
    except UnicodeEncodeError:
        clean = text.encode('ascii', errors='replace').decode('ascii')
        print(clean)

AWS_ENABLED = os.environ.get("AWS_ENABLED", "false").lower() == "true"
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
S3_BUCKET = os.environ.get("S3_BUCKET", "ids-logs-bucket")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")

def send_alert(alert):
    message = (
        f"[AegisCrypt ALERT] Threat Level: {alert['threat_level']}\n"
        f"IP: {alert['ip']} | Location: {alert['location']}\n"
        f"Failed Attempts: {alert['failed_attempts']} | Score: {alert['score']}\n"
        f"Time: {alert['timestamp']}"
    )
    if AWS_ENABLED:
        try:
            import boto3
            sns = boto3.client("sns", region_name=AWS_REGION)
            sns.publish(TopicArn=SNS_TOPIC_ARN, Message=message, Subject="AegisCrypt Threat Alert")
            safe_print(f"[SNS] Alert sent for {alert['ip']}")
        except Exception as e:
            safe_print(f"[SNS ERROR] {e}")
    else:
        safe_print(f"[SIMULATED SNS ALERT]\n{message}")

def store_log_s3(log):
    key = f"ids-logs/{datetime.datetime.utcnow().strftime('%Y/%m/%d')}/{log['ip']}_{log['timestamp'].replace(' ','_')}.json"
    if AWS_ENABLED:
        try:
            import boto3
            s3 = boto3.client("s3", region_name=AWS_REGION)
            s3.put_object(Bucket=S3_BUCKET, Key=key, Body=json.dumps(log), ContentType="application/json")
            safe_print(f"[S3] Log stored: {key}")
        except Exception as e:
            safe_print(f"[S3 ERROR] {e}")
    else:
        safe_print(f"[SIMULATED S3] Would store to s3://{S3_BUCKET}/{key}")

def put_cloudwatch_metric(threat_level):
    if AWS_ENABLED:
        try:
            import boto3
            cw = boto3.client("cloudwatch", region_name=AWS_REGION)
            cw.put_metric_data(
                Namespace="AegisCrypt/Threats",
                MetricData=[{
                    "MetricName": threat_level.replace(" ", ""),
                    "Value": 1,
                    "Unit": "Count"
                }]
            )
        except Exception as e:
            safe_print(f"[CloudWatch ERROR] {e}")
    else:
        safe_print(f"[SIMULATED CloudWatch] Metric: {threat_level}")

def lambda_handler(event, context):
    """Simulated Lambda entry point for serverless deployment."""
    from log_generator import generate_logs
    from ml_model import detect_anomalies
    logs = generate_logs(count=10)
    results = detect_anomalies(logs)
    alerts = []
    for log, score, label in results:
        log["threat_score"] = score
        log["threat_level"] = label
        if label in ("Suspicious", "Critical"):
            send_alert({"ip": log["ip"], "threat_level": label,
                        "score": score, "location": log["location"],
                        "failed_attempts": log["failed_attempts"], "timestamp": log["timestamp"]})
            alerts.append(log)
    return {"statusCode": 200, "body": json.dumps({"processed": len(logs), "alerts": len(alerts)})}
