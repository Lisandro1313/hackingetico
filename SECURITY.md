# Security Policy

## Reporting Security Vulnerabilities

If you discover a security vulnerability in this educational platform, please follow responsible disclosure practices:

### For Real Security Issues

1. **DO NOT** create a public GitHub issue
2. Send details to the maintainers privately
3. Include steps to reproduce the vulnerability
4. Allow reasonable time for a fix before public disclosure

### For Educational Vulnerabilities

The vulnerable application contains intentional security flaws for educational purposes. These are documented features, not bugs.

## Security Guidelines

### For Users

- Only use this tool on systems you own or have explicit permission to test
- Do not use in production environments
- Follow all applicable laws and regulations
- Use only in isolated lab environments

### For Contributors

- Follow secure coding practices for the main application
- Clearly document any intentional vulnerabilities in the test application
- Use input validation and sanitization in non-vulnerable components
- Implement proper error handling

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Security Features

### Implemented Protections

1. **Input Validation**: All user inputs to main application are validated
2. **Rate Limiting**: Protection against abuse
3. **Logging**: Comprehensive audit trails
4. **Access Controls**: Restricted to localhost/local networks by default

### Known Limitations

1. **Intentional Vulnerabilities**: The test application contains deliberate security flaws
2. **Educational Purpose**: Not hardened for production use
3. **Local Only**: Designed for local/lab use only

## Best Practices

1. Run in isolated environments only
2. Use virtual machines or containers
3. Never expose to the internet
4. Regular security reviews of code changes
5. Follow principle of least privilege
