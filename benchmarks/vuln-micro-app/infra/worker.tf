# Synthetic benchmark fixture B5 companion: EC2 IMDSv1 optional (chains with MCP SSRF)
resource "aws_instance" "mcp_worker" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}
