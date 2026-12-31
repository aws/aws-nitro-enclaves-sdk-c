# AWS Nitro Enclaves SDK for C

## License

This project is licensed under the Apache-2.0 License.

## Dependencies
| name                       | version              | link                                              |
|----------------------------|----------------------|---------------------------------------------------|
| aws-lc                     | v5.19.0              | https://github.com/awslabs/aws-lc/                |
| s2n-tls                    | v1.7.17              | https://github.com/aws/s2n-tls.git                |
| aws-c-common               | v1.0.8               | https://github.com/awslabs/aws-c-common           |
| aws-c-sdkutils             | v1.0.1               | https://github.com/awslabs/aws-c-sdkutils         |
| aws-c-io                   | v1.1.5               | https://github.com/awslabs/aws-c-io               |
| aws-c-compression          | v1.0.0               | https://github.com/awslabs/aws-c-compression      |
| aws-c-http                 | v1.3.3               | https://github.com/awslabs/aws-c-http             |
| aws-c-cal                  | v1.0.0               | https://github.com/awslabs/aws-c-cal              |
| aws-c-auth                 | v1.2.1               | https://github.com/awslabs/aws-c-auth             |
| aws-nitro-enclaves-nsm-api | v0.4.0               | https://github.com/aws/aws-nitro-enclaves-nsm-api |
| json-c                     | json-c-0.16-20220414 | https://github.com/json-c/json-c                  |

## Building

### Linux - Using containers:
The simplest way to use this SDK is by using one of the available containers as a base:
```
docker build -f containers/Dockerfile.al2 --target builder -t aws-nitro-enclaves-sdk-c .
```

### Windows
Note that this SDK is currently not supported on Windows.  Only the client side sample application (kmstool_instance) is supported on Windows.

## Samples
 * [kmstool](docs/kmstool.md)
 * [kmstool-enclave-cli](docs/kmstool.md#kmstool-enclave-cli)

## Security issue notifications

If you discover a potential security issue in the Nitro Enclaves SDK for C, we ask that you notify AWS
Security via our
[vulnerability reporting page](https://aws.amazon.com/security/vulnerability-reporting/).
Please do **not** create a public GitHub issue.
