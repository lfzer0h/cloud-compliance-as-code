output "vpc_id" {
  description = "ID of the segmented compliance VPC."
  value       = aws_vpc.compliance.id
}

output "public_subnet_ids" {
  description = "IDs of the public ingress subnets."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "IDs of the private application subnets."
  value       = aws_subnet.private[*].id
}

output "cde_subnet_ids" {
  description = "IDs of the isolated CDE subnets."
  value       = aws_subnet.cde_isolated[*].id
}

output "app_https_security_group_id" {
  description = "ID of the TLS-only hardened application security group."
  value       = aws_security_group.app_https.id
}

output "s3_vpc_endpoint_id" {
  description = "ID of the private S3 Gateway VPC Endpoint."
  value       = aws_vpc_endpoint.s3.id
}

output "vpc_flow_log_id" {
  description = "ID of the VPC Flow Log capturing all network traffic metadata."
  value       = aws_flow_log.vpc.id
}
