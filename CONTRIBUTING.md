# Contributing Guidelines

Thank you for considering contributing to AWS Security Automation! This document provides guidelines and instructions for contributing.

## Table of Contents
- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Workflow](#development-workflow)
- [Coding Standards](#coding-standards)
- [Testing Requirements](#testing-requirements)
- [Submitting Changes](#submitting-changes)
- [Review Process](#review-process)

## Code of Conduct

### Our Standards

We are committed to providing a welcoming and inclusive environment. Examples of behavior that contributes to a positive environment:

- Using welcoming and inclusive language
- Being respectful of differing viewpoints
- Gracefully accepting constructive criticism
- Focusing on what is best for the community
- Showing empathy towards other community members

### Unacceptable Behavior

- Harassment, trolling, or discriminatory comments
- Publishing others' private information
- Professional or personal attacks
- Other conduct inappropriate in a professional setting

## Getting Started

### Prerequisites

1. **GitHub Account**: Create an account at https://github.com
2. **Git**: Install Git on your local machine
3. **Python 3.11+**: Required for development
4. **AWS Account**: For testing (optional but recommended)

### Fork and Clone

```bash
# Fork the repository on GitHub (click "Fork" button)

# Clone your fork
git clone https://github.com/YOUR_USERNAME/aws-security-automation.git
cd aws-security-automation

# Add upstream remote
git remote add upstream https://github.com/ORIGINAL_OWNER/aws-security-automation.git

# Verify remotes
git remote -v
```

### Development Setup

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install development dependencies
pip install -r tests/requirements-test.txt
pip install -r lambda/requirements.txt

# Install pre-commit hooks
pip install pre-commit
pre-commit install
```

## Development Workflow

### 1. Create a Branch

```bash
# Update your fork
git checkout main
git pull upstream main
git push origin main

# Create feature branch
git checkout -b feature/your-feature-name

# Or for bug fixes
git checkout -b fix/issue-number-description
```

### Branch Naming Conventions

- `feature/` - New features
- `fix/` - Bug fixes
- `docs/` - Documentation changes
- `refactor/` - Code refactoring
- `test/` - Test additions or improvements
- `chore/` - Maintenance tasks

### 2. Make Changes

Follow these guidelines when making changes:

**Code Changes**:
- Keep changes focused and atomic
- Write clear, self-documenting code
- Add comments for complex logic
- Update relevant documentation

**Documentation Changes**:
- Use clear, concise language
- Include code examples where appropriate
- Check for typos and formatting

### 3. Write Tests

**All code changes must include tests**

```python
# tests/test_new_feature.py

def test_new_feature():
    """Test description explaining what this validates"""
    # Arrange
    input_data = create_test_data()

    # Act
    result = new_feature(input_data)

    # Assert
    assert result == expected_output
```

### 4. Run Tests Locally

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=lambda --cov-report=term-missing

# Check code formatting
black --check lambda/ tests/

# Run security scanner
bandit -r lambda/

# Lint code
pylint lambda/guardduty_handler.py
```

### 5. Commit Changes

Write clear, descriptive commit messages:

```bash
# Stage changes
git add .

# Commit with descriptive message
git commit -m "feat: add support for multi-region deployment

- Add CloudFormation cross-region configuration
- Update Lambda to handle regional resources
- Add tests for multi-region scenarios

Closes #123"
```

**Commit Message Format**:
```
<type>: <subject>

<body>

<footer>
```

**Types**:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `test`: Test additions/changes
- `refactor`: Code refactoring
- `chore`: Maintenance tasks
- `security`: Security improvements

### 6. Push Changes

```bash
# Push to your fork
git push origin feature/your-feature-name
```

## Coding Standards

### Python Style Guide

We follow **PEP 8** with some modifications:

```python
# Maximum line length: 120 characters
# Use 4 spaces for indentation (no tabs)
# Use docstrings for all functions and classes

def process_finding(finding: Dict, region: str) -> List[str]:
    """
    Process GuardDuty finding and execute response actions

    Args:
        finding: GuardDuty finding details dictionary
        region: AWS region where finding occurred

    Returns:
        List of actions taken during processing

    Raises:
        ValueError: If finding structure is invalid
    """
    if not finding:
        raise ValueError("Invalid finding structure")

    # Implementation here
    return actions_taken
```

### Type Hints

Use type hints for function parameters and return values:

```python
from typing import Dict, List, Optional

def extract_instance_id(finding: Dict) -> Optional[str]:
    """Extract EC2 instance ID from finding"""
    try:
        return finding['service']['instanceDetails']['instanceId']
    except KeyError:
        return None
```

### Error Handling

Always handle errors gracefully:

```python
def quarantine_instance(instance_id: str) -> bool:
    """Quarantine EC2 instance"""
    try:
        ec2.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[QUARANTINE_SG_ID]
        )
        logger.info(f"Instance {instance_id} quarantined")
        return True

    except ClientError as e:
        logger.error(f"Failed to quarantine {instance_id}: {e}")
        return False

    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        raise
```

### Logging

Use structured logging with appropriate levels:

```python
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Use appropriate log levels
logger.debug("Detailed debugging information")
logger.info("General information")
logger.warning("Warning message")
logger.error("Error occurred")
logger.critical("Critical issue")

# Include context in logs
logger.info(f"Processing finding {finding_id} with severity {severity}")
```

### Code Formatting

We use **Black** for code formatting:

```bash
# Format code
black lambda/ tests/

# Check formatting
black --check lambda/ tests/
```

## Testing Requirements

### Test Coverage

- Minimum 80% overall coverage
- 95% coverage for critical functions
- 100% coverage for error handling paths

### Test Structure

```python
class TestFeatureName:
    """Test suite for feature name"""

    def test_happy_path(self):
        """Test successful execution"""
        pass

    def test_error_handling(self):
        """Test error scenarios"""
        pass

    def test_edge_cases(self):
        """Test boundary conditions"""
        pass
```

### Mocking

Use `unittest.mock` for external dependencies:

```python
from unittest.mock import Mock, patch

@patch('guardduty_handler.ec2')
def test_with_mocked_ec2(mock_ec2):
    """Test with mocked EC2 client"""
    mock_ec2.describe_instances.return_value = {...}
    # Test implementation
```

## Submitting Changes

### Pull Request Process

1. **Update Documentation**
   - Update README.md if adding features
   - Add/update docstrings
   - Update relevant docs in `docs/`

2. **Create Pull Request**
   - Go to your fork on GitHub
   - Click "New Pull Request"
   - Select your feature branch
   - Fill out the PR template

3. **PR Title Format**
   ```
   [Type] Brief description of changes

   Examples:
   [Feature] Add multi-region support for Lambda
   [Fix] Correct IAM policy condition for instance tags
   [Docs] Update setup guide with new prerequisites
   ```

4. **PR Description Template**
   ```markdown
   ## Description
   Brief description of changes

   ## Related Issues
   Closes #123
   Fixes #456

   ## Type of Change
   - [ ] Bug fix
   - [ ] New feature
   - [ ] Documentation update
   - [ ] Code refactoring
   - [ ] Security improvement

   ## Testing
   - [ ] Unit tests added/updated
   - [ ] Integration tests added/updated
   - [ ] Manual testing performed

   ## Checklist
   - [ ] Code follows style guidelines
   - [ ] Tests pass locally
   - [ ] Documentation updated
   - [ ] Security considerations addressed
   - [ ] Breaking changes documented

   ## Screenshots (if applicable)
   ```

### PR Review Checklist

Before requesting review, ensure:

- ✅ All tests pass
- ✅ Code coverage maintained/improved
- ✅ No security issues (Bandit scan passes)
- ✅ Documentation updated
- ✅ Commit messages are clear
- ✅ No merge conflicts
- ✅ CI/CD pipeline passes

## Review Process

### Review Timeline

- **Initial Review**: Within 3 business days
- **Follow-up**: Within 2 business days
- **Final Approval**: When all feedback addressed

### What Reviewers Look For

1. **Code Quality**
   - Follows coding standards
   - Clear and maintainable
   - Proper error handling

2. **Testing**
   - Adequate test coverage
   - Tests are meaningful
   - Edge cases covered

3. **Security**
   - No security vulnerabilities
   - Follows least privilege
   - Secrets not exposed

4. **Documentation**
   - Code is documented
   - Changes explained in PR
   - User-facing docs updated

5. **Performance**
   - No performance regressions
   - Efficient algorithms
   - Resource usage considered

### Addressing Feedback

```bash
# Make requested changes
git add .
git commit -m "address: implement reviewer feedback on error handling"
git push origin feature/your-feature-name
```

### Merge Requirements

PRs are merged when:
- ✅ At least 1 approval from maintainer
- ✅ All CI/CD checks pass
- ✅ No merge conflicts
- ✅ All feedback addressed

## Areas for Contribution

### High Priority

- 🔴 **Security improvements**: IAM policies, encryption, secrets management
- 🔴 **Test coverage**: Increase coverage for edge cases
- 🔴 **Documentation**: Examples, tutorials, architecture diagrams

### Medium Priority

- 🟡 **New features**: Additional threat response actions
- 🟡 **Integrations**: JIRA, ServiceNow, PagerDuty
- 🟡 **Performance**: Optimization, caching, batching

### Low Priority

- 🟢 **Code cleanup**: Refactoring, removing tech debt
- 🟢 **Tooling**: Development tools, CI/CD improvements
- 🟢 **Examples**: More sample events, use cases

## Getting Help

### Resources

- **Documentation**: See `docs/` directory
- **Issues**: Check existing issues on GitHub
- **Discussions**: Use GitHub Discussions for questions

### Asking Questions

When asking questions:

1. Search existing issues/discussions first
2. Provide context and details
3. Include relevant code snippets
4. Describe what you've tried
5. Specify your environment

**Good Question Example**:
```markdown
**Question**: How do I add support for a new GuardDuty finding type?

**Context**: I want to add automated response for `Recon:EC2/PortProbeUnprotectedPort` findings.

**What I've tried**:
- Added handler function in guardduty_handler.py
- Updated process_security_finding() to call new handler
- Added test cases

**Issue**: Tests pass but Lambda doesn't trigger. CloudWatch shows no errors.

**Environment**:
- Python 3.11
- AWS region: us-east-1
- CloudFormation template version: 1.0
```

## Recognition

Contributors are recognized in:

- **README.md**: Contributors section
- **Release Notes**: Feature attribution
- **GitHub**: Contributor badge

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.

## Contact

- **Maintainer**: [Your GitHub username]
- **Email**: your.email@example.com
- **Discussions**: GitHub Discussions

---

**Thank you for contributing to AWS Security Automation!**

We appreciate your time and effort in making this project better.

**Last Updated**: October 2025
