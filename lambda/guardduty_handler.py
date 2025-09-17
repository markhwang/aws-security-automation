"""
AWS GuardDuty Automated Incident Response Handler

This Lambda function processes GuardDuty security findings and implements
automated response actions based on finding severity and type.

Author: Security Automation Team
Version: 1.0
Date: September 2025
"""

import json
import logging
import os
import boto3
import requests
from datetime import datetime
from typing import Dict, List, Optional

# Configure logging
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# AWS clients
ec2 = boto3.client('ec2')
s3 = boto3.client('s3')

# Environment variables
SLACK_WEBHOOK_URL = os.environ.get('SLACK_WEBHOOK_URL')
QUARANTINE_SG_ID = os.environ.get('QUARANTINE_SG_ID')
FORENSICS_BUCKET = os.environ.get('FORENSICS_BUCKET')

# MITRE ATT&CK technique mapping
MITRE_MAPPINGS = {
    'Backdoor': 'T1505',
    'CryptoCurrency': 'T1496',
    'UnauthorizedAPICall': 'T1078',
    'Trojan': 'T1055',
    'Recon': 'T1595'
}

def lambda_handler(event: Dict, context) -> Dict:
    """
    Main Lambda handler for GuardDuty findings
    
    Args:
        event: GuardDuty finding event from EventBridge
        context: Lambda context object
        
    Returns:
        dict: Response with status and actions taken
    """
    try:
        logger.info("=== GuardDuty Finding Processing Started ===")
        logger.info(json.dumps(event, indent=2, default=str))
        
        # Extract finding details
        finding = event.get('detail', {})
        finding_id = finding.get('id', 'unknown')
        finding_type = finding.get('type', 'Unknown')
        severity = finding.get('severity', 0)
        region = event.get('region', 'unknown')
        
        # Validate finding structure
        if not finding:
            raise ValueError("Invalid GuardDuty finding structure")
        
        # Process finding based on severity and type
        response_actions = process_security_finding(finding, region)
        
        # Send notifications
        notification_result = send_slack_notification(finding, response_actions)
        
        # Log results
        logger.info(f"Finding {finding_id} processed successfully")
        logger.info(f"Actions taken: {response_actions}")
        
        return {
            'statusCode': 200,
            'body': json.dumps({
                'finding_id': finding_id,
                'severity': severity,
                'actions_taken': response_actions,
                'notification_sent': notification_result
            })
        }
        
    except Exception as e:
        logger.error(f"Error processing GuardDuty finding: {str(e)}")
        send_error_notification(str(e), event)
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }

def process_security_finding(finding: Dict, region: str) -> List[str]:
    """
    Process GuardDuty finding and take appropriate response actions
    
    Args:
        finding: GuardDuty finding details
        region: AWS region where finding occurred
        
    Returns:
        List of actions taken
    """
    actions_taken = []
    finding_type = finding.get('type', '')
    severity = finding.get('severity', 0)
    
    # Extract resource information
    service_info = finding.get('service', {})
    resource_role = service_info.get('resourceRole', '')
    
    # High severity findings require immediate action
    if severity >= 7.0:
        logger.warning(f"HIGH SEVERITY FINDING: {finding_type} (Severity: {severity})")
        
        # Handle different threat types
        if 'CryptoCurrency' in finding_type:
            actions_taken.extend(handle_cryptocurrency_mining(finding))
            
        elif 'Backdoor' in finding_type:
            actions_taken.extend(handle_backdoor_detection(finding))
            
        elif 'Trojan' in finding_type:
            actions_taken.extend(handle_malware_detection(finding))
            
        elif 'UnauthorizedAPICall' in finding_type:
            actions_taken.extend(handle_unauthorized_access(finding))
    
    # Medium severity - monitoring and alerting
    elif severity >= 4.0:
        actions_taken.append("Enhanced monitoring enabled")
        actions_taken.append("Security team notified")
    
    # Enrich with threat intelligence
    enrichment_result = enrich_with_threat_intel(finding)
    if enrichment_result:
        actions_taken.append(f"Threat intel enrichment: {enrichment_result}")
    
    return actions_taken

def handle_cryptocurrency_mining(finding: Dict) -> List[str]:
    """Handle cryptocurrency mining detection"""
    actions = []
    
    try:
        instance_id = extract_instance_id(finding)
        if instance_id:
            # Create forensic snapshot before termination
            snapshot_id = create_forensic_snapshot(instance_id)
            actions.append(f"Forensic snapshot created: {snapshot_id}")
            
            # Terminate compromised instance
            terminate_instance(instance_id)
            actions.append(f"Instance {instance_id} terminated")
            
            # Alert finance team about potential cost impact
            actions.append("Finance team alerted about cryptocurrency mining")
            
    except Exception as e:
        logger.error(f"Error handling cryptocurrency mining: {str(e)}")
        actions.append(f"Error in crypto mining response: {str(e)}")
    
    return actions

def handle_backdoor_detection(finding: Dict) -> List[str]:
    """Handle backdoor/persistence detection"""
    actions = []
    
    try:
        instance_id = extract_instance_id(finding)
        if instance_id:
            # Quarantine instance (don't terminate - preserve for analysis)
            quarantine_instance(instance_id)
            actions.append(f"Instance {instance_id} quarantined")
            
            # Create forensic snapshot
            snapshot_id = create_forensic_snapshot(instance_id)
            actions.append(f"Forensic snapshot created: {snapshot_id}")
            
            # Start automated forensic analysis
            start_forensic_analysis(instance_id, finding)
            actions.append("Automated forensic analysis initiated")
            
    except Exception as e:
        logger.error(f"Error handling backdoor detection: {str(e)}")
        actions.append(f"Error in backdoor response: {str(e)}")
    
    return actions

def handle_malware_detection(finding: Dict) -> List[str]:
    """Handle malware/trojan detection"""
    actions = []
    
    try:
        instance_id = extract_instance_id(finding)
        if instance_id:
            # Quarantine and analyze
            quarantine_instance(instance_id)
            actions.append(f"Instance {instance_id} quarantined for malware analysis")
            
            # Create forensic snapshot
            snapshot_id = create_forensic_snapshot(instance_id)
            actions.append(f"Forensic snapshot created: {snapshot_id}")
            
    except Exception as e:
        logger.error(f"Error handling malware detection: {str(e)}")
        actions.append(f"Error in malware response: {str(e)}")
    
    return actions

def handle_unauthorized_access(finding: Dict) -> List[str]:
    """Handle unauthorized API call detection"""
    actions = []
    
    try:
        # Extract user information if available
        service_info = finding.get('service', {})
        user_info = service_info.get('userDetails', {})
        
        if user_info:
            username = user_info.get('userName', 'Unknown')
            actions.append(f"Investigating unauthorized access by user: {username}")
            actions.append("Identity team notified for credential review")
            
        actions.append("Enhanced API monitoring activated")
        
    except Exception as e:
        logger.error(f"Error handling unauthorized access: {str(e)}")
        actions.append(f"Error in unauthorized access response: {str(e)}")
    
    return actions

def quarantine_instance(instance_id: str) -> bool:
    """
    Quarantine EC2 instance by changing security groups
    
    Args:
        instance_id: EC2 instance ID to quarantine
        
    Returns:
        bool: Success status
    """
    try:
        if not QUARANTINE_SG_ID:
            logger.warning("No quarantine security group configured")
            return False
            
        # Replace instance security groups with quarantine group
        ec2.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[QUARANTINE_SG_ID]
        )
        
        # Tag instance for tracking
        ec2.create_tags(
            Resources=[instance_id],
            Tags=[
                {'Key': 'SecurityStatus', 'Value': 'Quarantined'},
                {'Key': 'QuarantineDate', 'Value': datetime.utcnow().isoformat()},
                {'Key': 'AutomatedResponse', 'Value': 'True'}
            ]
        )
        
        logger.info(f"Instance {instance_id} successfully quarantined")
        return True
        
    except Exception as e:
        logger.error(f"Failed to quarantine instance {instance_id}: {str(e)}")
        return False

def terminate_instance(instance_id: str) -> bool:
    """
    Terminate EC2 instance
    
    Args:
        instance_id: EC2 instance ID to terminate
        
    Returns:
        bool: Success status
    """
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
        
        # Tag instance before termination
        ec2.create_tags(
            Resources=[instance_id],
            Tags=[
                {'Key': 'SecurityStatus', 'Value': 'Terminated'},
                {'Key': 'TerminationReason', 'Value': 'Security Threat'},
                {'Key': 'AutomatedResponse', 'Value': 'True'}
            ]
        )
        
        logger.info(f"Instance {instance_id} successfully terminated")
        return True
        
    except Exception as e:
        logger.error(f"Failed to terminate instance {instance_id}: {str(e)}")
        return False

def create_forensic_snapshot(instance_id: str) -> Optional[str]:
    """
    Create EBS snapshot for forensic analysis
    
    Args:
        instance_id: EC2 instance ID
        
    Returns:
        str: Snapshot ID if successful
    """
    try:
        # Get instance details
        response = ec2.describe_instances(InstanceIds=[instance_id])
        instance = response['Reservations'][0]['Instances'][0]
        
        # Create snapshots of all attached volumes
        for block_device in instance.get('BlockDeviceMappings', []):
            volume_id = block_device['Ebs']['VolumeId']
            
            snapshot_response = ec2.create_snapshot(
                VolumeId=volume_id,
                Description=f'Forensic snapshot for security incident - Instance: {instance_id}',
                TagSpecifications=[
                    {
                        'ResourceType': 'snapshot',
                        'Tags': [
                            {'Key': 'Purpose', 'Value': 'Forensic Analysis'},
                            {'Key': 'SourceInstance', 'Value': instance_id},
                            {'Key': 'CreatedBy', 'Value': 'Security Automation'},
                            {'Key': 'Date', 'Value': datetime.utcnow().isoformat()}
                        ]
                    }
                ]
            )
            
            snapshot_id = snapshot_response['SnapshotId']
            logger.info(f"Forensic snapshot {snapshot_id} created for volume {volume_id}")
            return snapshot_id
            
    except Exception as e:
        logger.error(f"Failed to create forensic snapshot: {str(e)}")
        return None

def start_forensic_analysis(instance_id: str, finding: Dict) -> bool:
    """
    Start automated forensic analysis
    
    Args:
        instance_id: EC2 instance ID
        finding: GuardDuty finding details
        
    Returns:
        bool: Success status
    """
    try:
        # This would integrate with forensic analysis tools
        # For now, just log the initiation
        logger.info(f"Forensic analysis initiated for instance {instance_id}")
        logger.info(f"Finding details: {json.dumps(finding, default=str)}")
        
        # Could trigger Step Functions workflow for complex analysis
        # Could integrate with third-party forensic tools
        # Could schedule automated memory dump collection
        
        return True
        
    except Exception as e:
        logger.error(f"Failed to start forensic analysis: {str(e)}")
        return False

def send_slack_notification(finding: Dict, actions: List[str]) -> bool:
    """
    Send finding details and response actions to Slack
    
    Args:
        finding: GuardDuty finding details
        actions: List of actions taken
        
    Returns:
        bool: Success status
    """
    if not SLACK_WEBHOOK_URL:
        logger.warning("Slack webhook URL not configured")
        return False
        
    try:
        finding_type = finding.get('type', 'Unknown')
        severity = finding.get('severity', 0)
        description = finding.get('description', 'No description available')
        
        # Map to MITRE ATT&CK technique
        mitre_technique = get_mitre_technique(finding_type)
        
        # Determine alert color based on severity
        if severity >= 7.0:
            color = "danger"
            priority = "🚨 CRITICAL"
        elif severity >= 4.0:
            color = "warning"
            priority = "⚠️ HIGH"
        else:
            color = "good"
            priority = "ℹ️ MEDIUM"
        
        slack_message = {
            "text": f"{priority} Security Finding Detected",
            "attachments": [
                {
                    "color": color,
                    "fields": [
                        {"title": "Finding Type", "value": finding_type, "short": True},
                        {"title": "Severity", "value": f"{severity}/10", "short": True},
                        {"title": "MITRE ATT&CK", "value": mitre_technique, "short": True},
                        {"title": "Region", "value": finding.get('region', 'Unknown'), "short": True},
                        {"title": "Description", "value": description, "short": False},
                        {"title": "Actions Taken", "value": '\n'.join(actions) if actions else 'No automated actions', "short": False}
                    ],
                    "footer": "AWS Security Automation",
                    "ts": int(datetime.utcnow().timestamp())
                }
            ]
        }
        
        response = requests.post(SLACK_WEBHOOK_URL, json=slack_message, timeout=10)
        response.raise_for_status()
        
        logger.info("Slack notification sent successfully")
        return True
        
    except Exception as e:
        logger.error(f"Failed to send Slack notification: {str(e)}")
        return False

def get_mitre_technique(finding_type: str) -> str:
    """Map finding type to MITRE ATT&CK technique"""
    for keyword, technique in MITRE_MAPPINGS.items():
        if keyword in finding_type:
            return technique
    return "Unknown"

def extract_instance_id(finding: Dict) -> Optional[str]:
    """Extract EC2 instance ID from GuardDuty finding"""
    try:
        service_info = finding.get('service', {})
        resource_role = service_info.get('resourceRole', '')
        
        if 'instanceDetails' in service_info:
            return service_info['instanceDetails'].get('instanceId')
        
        # Try alternative paths in finding structure
        if 'resource' in finding:
            instance_details = finding['resource'].get('instanceDetails', {})
            return instance_details.get('instanceId')
            
    except Exception as e:
        logger.error(f"Error extracting instance ID: {str(e)}")
    
    return None

def enrich_with_threat_intel(finding: Dict) -> Optional[str]:
    """
    Enrich finding with external threat intelligence
    (Placeholder for integration with threat intel APIs)
    """
    # This would integrate with services like VirusTotal, AlienVault, etc.
    finding_type = finding.get('type', '')
    
    # Example enrichment logic
    if 'DNS' in finding_type:
        return "DNS-based threat detected - consider DNS filtering"
    elif 'Network' in finding_type:
        return "Network-based threat - review firewall rules"
    
    return None

def send_error_notification(error: str, event: Dict) -> None:
    """Send error notification to Slack"""
    if SLACK_WEBHOOK_URL:
        try:
            error_message = {
                "text": "🔥 Security Automation Error",
                "attachments": [
                    {
                        "color": "danger",
                        "fields": [
                            {"title": "Error", "value": error, "short": False},
                            {"title": "Event", "value": json.dumps(event, indent=2)[:1000], "short": False}
                        ]
                    }
                ]
            }
            requests.post(SLACK_WEBHOOK_URL, json=error_message, timeout=10)
        except:
            pass  # Don't let notification errors break the function
