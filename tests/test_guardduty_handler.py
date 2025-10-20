"""
Unit tests for GuardDuty incident response handler

This test suite validates the core functionality of the automated
incident response system using pytest and moto for AWS mocking.
"""

import json
import os
import pytest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime

# Add lambda directory to path
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'lambda'))

from guardduty_handler import (
    lambda_handler,
    process_security_finding,
    handle_cryptocurrency_mining,
    handle_backdoor_detection,
    handle_malware_detection,
    handle_unauthorized_access,
    quarantine_instance,
    terminate_instance,
    create_forensic_snapshot,
    extract_instance_id,
    get_mitre_technique,
    send_slack_notification
)


# =====================================================================
# Test Fixtures
# =====================================================================

@pytest.fixture
def crypto_mining_event():
    """Load cryptocurrency mining test event"""
    with open('examples/sample-events/cryptocurrency-mining.json', 'r') as f:
        return json.load(f)


@pytest.fixture
def backdoor_event():
    """Load backdoor detection test event"""
    with open('examples/sample-events/backdoor-detection.json', 'r') as f:
        return json.load(f)


@pytest.fixture
def unauthorized_access_event():
    """Load unauthorized access test event"""
    with open('examples/sample-events/unauthorized-access.json', 'r') as f:
        return json.load(f)


@pytest.fixture
def mock_env_vars(monkeypatch):
    """Set up environment variables for testing"""
    monkeypatch.setenv('SLACK_WEBHOOK_URL', 'https://hooks.slack.com/services/TEST/TEST/TEST')
    monkeypatch.setenv('QUARANTINE_SG_ID', 'sg-12345678')
    monkeypatch.setenv('FORENSICS_BUCKET', 'test-forensics-bucket')


@pytest.fixture
def mock_ec2_client():
    """Mock EC2 client"""
    with patch('guardduty_handler.ec2') as mock_ec2:
        yield mock_ec2


@pytest.fixture
def mock_s3_client():
    """Mock S3 client"""
    with patch('guardduty_handler.s3') as mock_s3:
        yield mock_s3


@pytest.fixture
def mock_requests():
    """Mock requests library for Slack notifications"""
    with patch('guardduty_handler.requests') as mock_req:
        mock_response = Mock()
        mock_response.raise_for_status = Mock()
        mock_req.post.return_value = mock_response
        yield mock_req


# =====================================================================
# Lambda Handler Tests
# =====================================================================

class TestLambdaHandler:
    """Test suite for main Lambda handler function"""

    def test_lambda_handler_success(self, crypto_mining_event, mock_env_vars, mock_ec2_client, mock_requests):
        """Test successful processing of GuardDuty finding"""
        # Mock EC2 responses
        mock_ec2_client.describe_instances.return_value = {
            'Reservations': [{
                'Instances': [{
                    'InstanceId': 'i-0123456789abcdef0',
                    'BlockDeviceMappings': [{
                        'Ebs': {'VolumeId': 'vol-12345678'}
                    }]
                }]
            }]
        }
        mock_ec2_client.create_snapshot.return_value = {
            'SnapshotId': 'snap-12345678'
        }

        # Execute handler
        result = lambda_handler(crypto_mining_event, None)

        # Validate response
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert 'finding_id' in body
        assert body['severity'] == 8.5
        assert isinstance(body['actions_taken'], list)

    def test_lambda_handler_invalid_event(self):
        """Test handler with invalid event structure"""
        invalid_event = {'invalid': 'structure'}

        result = lambda_handler(invalid_event, None)

        assert result['statusCode'] == 500
        assert 'error' in json.loads(result['body'])

    def test_lambda_handler_exception_handling(self, crypto_mining_event, mock_env_vars):
        """Test error handling when exceptions occur"""
        with patch('guardduty_handler.process_security_finding', side_effect=Exception('Test error')):
            result = lambda_handler(crypto_mining_event, None)

            assert result['statusCode'] == 500
            body = json.loads(result['body'])
            assert 'error' in body


# =====================================================================
# Security Finding Processing Tests
# =====================================================================

class TestSecurityFindingProcessing:
    """Test suite for security finding processing logic"""

    def test_high_severity_cryptocurrency_detection(self, mock_env_vars):
        """Test processing of high-severity cryptocurrency mining finding"""
        finding = {
            'type': 'CryptoCurrency:EC2/BitcoinTool.B!DNS',
            'severity': 8.5,
            'service': {'resourceRole': 'TARGET'}
        }

        with patch('guardduty_handler.handle_cryptocurrency_mining', return_value=['Action taken']) as mock_handler:
            actions = process_security_finding(finding, 'us-east-1')

            mock_handler.assert_called_once_with(finding)
            assert 'Action taken' in actions

    def test_high_severity_backdoor_detection(self, mock_env_vars):
        """Test processing of backdoor detection finding"""
        finding = {
            'type': 'Backdoor:EC2/C&CActivity.B!DNS',
            'severity': 9.2,
            'service': {'resourceRole': 'ACTOR'}
        }

        with patch('guardduty_handler.handle_backdoor_detection', return_value=['Quarantined']) as mock_handler:
            actions = process_security_finding(finding, 'us-west-2')

            mock_handler.assert_called_once_with(finding)
            assert 'Quarantined' in actions

    def test_medium_severity_finding(self, mock_env_vars):
        """Test processing of medium-severity finding"""
        finding = {
            'type': 'Recon:EC2/PortProbeUnprotectedPort',
            'severity': 5.0,
            'service': {'resourceRole': 'TARGET'}
        }

        actions = process_security_finding(finding, 'us-east-1')

        assert 'Enhanced monitoring enabled' in actions
        assert 'Security team notified' in actions

    def test_low_severity_finding(self, mock_env_vars):
        """Test processing of low-severity finding"""
        finding = {
            'type': 'UnauthorizedAccess:EC2/SSHBruteForce',
            'severity': 2.0,
            'service': {'resourceRole': 'TARGET'}
        }

        actions = process_security_finding(finding, 'us-east-1')

        # Low severity should not trigger automated responses
        assert not any('terminated' in action.lower() for action in actions)


# =====================================================================
# Threat Handler Tests
# =====================================================================

class TestThreatHandlers:
    """Test suite for specific threat type handlers"""

    def test_cryptocurrency_mining_handler(self, mock_env_vars, mock_ec2_client):
        """Test cryptocurrency mining response actions"""
        finding = {
            'service': {
                'instanceDetails': {
                    'instanceId': 'i-0123456789abcdef0'
                }
            }
        }

        # Mock EC2 responses
        mock_ec2_client.describe_instances.return_value = {
            'Reservations': [{
                'Instances': [{
                    'InstanceId': 'i-0123456789abcdef0',
                    'BlockDeviceMappings': [{
                        'Ebs': {'VolumeId': 'vol-12345678'}
                    }]
                }]
            }]
        }
        mock_ec2_client.create_snapshot.return_value = {
            'SnapshotId': 'snap-12345678'
        }

        actions = handle_cryptocurrency_mining(finding)

        # Verify snapshot was created
        mock_ec2_client.create_snapshot.assert_called_once()
        # Verify instance was terminated
        mock_ec2_client.terminate_instances.assert_called_once()

        assert any('snapshot' in action.lower() for action in actions)
        assert any('terminated' in action.lower() for action in actions)

    def test_backdoor_detection_handler(self, mock_env_vars, mock_ec2_client):
        """Test backdoor detection response actions"""
        finding = {
            'service': {
                'instanceDetails': {
                    'instanceId': 'i-9876543210fedcba0'
                }
            }
        }

        # Mock EC2 responses
        mock_ec2_client.describe_instances.return_value = {
            'Reservations': [{
                'Instances': [{
                    'InstanceId': 'i-9876543210fedcba0',
                    'BlockDeviceMappings': [{
                        'Ebs': {'VolumeId': 'vol-87654321'}
                    }]
                }]
            }]
        }
        mock_ec2_client.create_snapshot.return_value = {
            'SnapshotId': 'snap-87654321'
        }

        actions = handle_backdoor_detection(finding)

        # Verify instance was quarantined (not terminated)
        mock_ec2_client.modify_instance_attribute.assert_called_once()
        # Verify forensic snapshot was created
        mock_ec2_client.create_snapshot.assert_called_once()

        assert any('quarantined' in action.lower() for action in actions)
        assert any('forensic' in action.lower() for action in actions)

    def test_unauthorized_access_handler(self, mock_env_vars):
        """Test unauthorized access response actions"""
        finding = {
            'service': {
                'userDetails': {
                    'userName': 'database-admin'
                }
            }
        }

        actions = handle_unauthorized_access(finding)

        assert any('database-admin' in action for action in actions)
        assert any('Identity team' in action for action in actions)


# =====================================================================
# EC2 Action Tests
# =====================================================================

class TestEC2Actions:
    """Test suite for EC2 instance actions"""

    def test_quarantine_instance_success(self, mock_env_vars, mock_ec2_client):
        """Test successful instance quarantine"""
        instance_id = 'i-0123456789abcdef0'

        result = quarantine_instance(instance_id)

        assert result is True
        mock_ec2_client.modify_instance_attribute.assert_called_once_with(
            InstanceId=instance_id,
            Groups=['sg-12345678']
        )
        mock_ec2_client.create_tags.assert_called_once()

    def test_quarantine_instance_no_sg_configured(self, monkeypatch, mock_ec2_client):
        """Test quarantine when no security group is configured"""
        monkeypatch.delenv('QUARANTINE_SG_ID', raising=False)

        result = quarantine_instance('i-0123456789abcdef0')

        assert result is False
        mock_ec2_client.modify_instance_attribute.assert_not_called()

    def test_terminate_instance_success(self, mock_env_vars, mock_ec2_client):
        """Test successful instance termination"""
        instance_id = 'i-0123456789abcdef0'

        result = terminate_instance(instance_id)

        assert result is True
        mock_ec2_client.terminate_instances.assert_called_once_with(
            InstanceIds=[instance_id]
        )
        mock_ec2_client.create_tags.assert_called_once()

    def test_create_forensic_snapshot_success(self, mock_env_vars, mock_ec2_client):
        """Test forensic snapshot creation"""
        instance_id = 'i-0123456789abcdef0'

        mock_ec2_client.describe_instances.return_value = {
            'Reservations': [{
                'Instances': [{
                    'InstanceId': instance_id,
                    'BlockDeviceMappings': [{
                        'Ebs': {'VolumeId': 'vol-12345678'}
                    }]
                }]
            }]
        }
        mock_ec2_client.create_snapshot.return_value = {
            'SnapshotId': 'snap-12345678'
        }

        snapshot_id = create_forensic_snapshot(instance_id)

        assert snapshot_id == 'snap-12345678'
        mock_ec2_client.create_snapshot.assert_called_once()


# =====================================================================
# Utility Function Tests
# =====================================================================

class TestUtilityFunctions:
    """Test suite for utility functions"""

    def test_extract_instance_id_from_service(self):
        """Test extracting instance ID from service details"""
        finding = {
            'service': {
                'instanceDetails': {
                    'instanceId': 'i-0123456789abcdef0'
                }
            }
        }

        instance_id = extract_instance_id(finding)

        assert instance_id == 'i-0123456789abcdef0'

    def test_extract_instance_id_from_resource(self):
        """Test extracting instance ID from resource details"""
        finding = {
            'resource': {
                'instanceDetails': {
                    'instanceId': 'i-9876543210fedcba0'
                }
            }
        }

        instance_id = extract_instance_id(finding)

        assert instance_id == 'i-9876543210fedcba0'

    def test_extract_instance_id_not_found(self):
        """Test instance ID extraction when not present"""
        finding = {'service': {}, 'resource': {}}

        instance_id = extract_instance_id(finding)

        assert instance_id is None

    def test_get_mitre_technique_cryptocurrency(self):
        """Test MITRE ATT&CK mapping for cryptocurrency mining"""
        finding_type = 'CryptoCurrency:EC2/BitcoinTool.B!DNS'

        technique = get_mitre_technique(finding_type)

        assert technique == 'T1496'

    def test_get_mitre_technique_backdoor(self):
        """Test MITRE ATT&CK mapping for backdoor"""
        finding_type = 'Backdoor:EC2/C&CActivity.B!DNS'

        technique = get_mitre_technique(finding_type)

        assert technique == 'T1505'

    def test_get_mitre_technique_unknown(self):
        """Test MITRE ATT&CK mapping for unknown type"""
        finding_type = 'Unknown:Finding:Type'

        technique = get_mitre_technique(finding_type)

        assert technique == 'Unknown'


# =====================================================================
# Notification Tests
# =====================================================================

class TestNotifications:
    """Test suite for notification functionality"""

    def test_send_slack_notification_high_severity(self, mock_env_vars, mock_requests):
        """Test Slack notification for high-severity finding"""
        finding = {
            'type': 'CryptoCurrency:EC2/BitcoinTool.B!DNS',
            'severity': 8.5,
            'description': 'Cryptocurrency mining detected',
            'region': 'us-east-1'
        }
        actions = ['Instance terminated', 'Snapshot created']

        result = send_slack_notification(finding, actions)

        assert result is True
        mock_requests.post.assert_called_once()

        # Verify message structure
        call_args = mock_requests.post.call_args
        message = call_args[1]['json']
        assert 'CRITICAL' in message['text']
        assert message['attachments'][0]['color'] == 'danger'

    def test_send_slack_notification_medium_severity(self, mock_env_vars, mock_requests):
        """Test Slack notification for medium-severity finding"""
        finding = {
            'type': 'Recon:EC2/PortProbe',
            'severity': 5.0,
            'description': 'Port scanning detected',
            'region': 'us-west-2'
        }
        actions = ['Monitoring enabled']

        result = send_slack_notification(finding, actions)

        assert result is True
        message = mock_requests.post.call_args[1]['json']
        assert 'HIGH' in message['text']
        assert message['attachments'][0]['color'] == 'warning'

    def test_send_slack_notification_no_webhook(self, monkeypatch, mock_requests):
        """Test notification when webhook URL is not configured"""
        monkeypatch.delenv('SLACK_WEBHOOK_URL', raising=False)

        finding = {'type': 'Test', 'severity': 5.0}
        result = send_slack_notification(finding, [])

        assert result is False
        mock_requests.post.assert_not_called()


# =====================================================================
# Integration Tests
# =====================================================================

class TestIntegration:
    """Integration tests for end-to-end workflows"""

    def test_full_cryptocurrency_mining_workflow(self, crypto_mining_event, mock_env_vars,
                                                   mock_ec2_client, mock_requests):
        """Test complete workflow for cryptocurrency mining detection"""
        # Mock all AWS responses
        mock_ec2_client.describe_instances.return_value = {
            'Reservations': [{
                'Instances': [{
                    'InstanceId': 'i-0123456789abcdef0',
                    'BlockDeviceMappings': [{
                        'Ebs': {'VolumeId': 'vol-12345678'}
                    }]
                }]
            }]
        }
        mock_ec2_client.create_snapshot.return_value = {'SnapshotId': 'snap-12345678'}

        # Execute full workflow
        result = lambda_handler(crypto_mining_event, None)

        # Verify response
        assert result['statusCode'] == 200
        body = json.loads(result['body'])

        # Verify actions were taken
        assert body['severity'] == 8.5
        assert len(body['actions_taken']) > 0

        # Verify Slack notification was sent
        assert body['notification_sent'] is True
        mock_requests.post.assert_called_once()


# =====================================================================
# Parametrized Tests
# =====================================================================

@pytest.mark.parametrize("severity,expected_actions", [
    (9.0, True),   # High severity - actions expected
    (7.0, True),   # High threshold - actions expected
    (6.9, False),  # Below threshold - no automated actions
    (4.0, False),  # Medium severity - monitoring only
    (2.0, False),  # Low severity - no automated actions
])
def test_severity_based_response(severity, expected_actions, mock_env_vars):
    """Test that responses are triggered based on severity thresholds"""
    finding = {
        'type': 'CryptoCurrency:EC2/BitcoinTool.B!DNS',
        'severity': severity,
        'service': {'resourceRole': 'TARGET'}
    }

    with patch('guardduty_handler.handle_cryptocurrency_mining', return_value=['Terminated']) as mock_handler:
        actions = process_security_finding(finding, 'us-east-1')

        if expected_actions:
            mock_handler.assert_called_once()
        else:
            mock_handler.assert_not_called()


@pytest.mark.parametrize("finding_type,expected_technique", [
    ('CryptoCurrency:EC2/BitcoinTool.B!DNS', 'T1496'),
    ('Backdoor:EC2/C&CActivity.B!DNS', 'T1505'),
    ('UnauthorizedAccess:IAMUser/MaliciousIPCaller', 'T1078'),
    ('Trojan:EC2/DNSDataExfiltration', 'T1055'),
    ('Recon:EC2/PortProbeUnprotectedPort', 'T1595'),
    ('Unknown:Finding:Type', 'Unknown'),
])
def test_mitre_attack_mapping(finding_type, expected_technique):
    """Test MITRE ATT&CK technique mapping for various finding types"""
    technique = get_mitre_technique(finding_type)
    assert technique == expected_technique


if __name__ == '__main__':
    pytest.main([__file__, '-v', '--cov=guardduty_handler', '--cov-report=html'])
