terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.100"
    }
  }
}

# ==============================================================================
# NUBE 1: AWS - Red Privada, Firewall Perimetral y Respaldos Cifrados AES-256
# ==============================================================================
provider "aws" {
  region = "us-east-1"
}

resource "aws_vpc" "clinica_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  tags = {
    Name        = "VPC-Clinica-Segura"
    Environment = "Produccion"
  }
}

resource "aws_subnet" "clinica_subnet_privada" {
  vpc_id     = aws_vpc.clinica_vpc.id
  cidr_block = "10.0.1.0/24"
  tags = {
    Name = "Subnet-Privada-API-SQL"
  }
}

# Control de Firewall: solo permite HTTPS (443) y bloquea por defecto SMB (445)
resource "aws_security_group" "clinica_firewall" {
  name        = "clinica-api-firewall"
  description = "Permite unicamente trafico HTTPS hacia la API y bloquea SMB 445"
  vpc_id      = aws_vpc.clinica_vpc.id

  ingress {
    description = "HTTPS Seguro hacia API REST"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "Firewall-Clinica-APT29-Defense"
  }
}

# Control de Cifrado en Reposo (AES-256) para Respaldos de Expedientes Medicos
resource "aws_s3_bucket" "clinica_backups" {
  bucket = "clinica-expedientes-backups-seguros-2026"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "backups_aes256" {
  bucket = aws_s3_bucket.clinica_backups.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# ==============================================================================
# NUBE 2: AZURE - Monitoreo Centralizado (SIEM) y Auditoria ISO 27001
# ==============================================================================
provider "azurerm" {
  features {}
}

resource "azurerm_resource_group" "clinica_sec_rg" {
  name     = "rg-clinica-seguridad-multicloud"
  location = "East US"
}

# Control de Monitoreo: Azure Log Analytics / Azure Security Center
resource "azurerm_log_analytics_workspace" "clinica_siem" {
  name                = "law-clinica-monitoreo-siem"
  location            = azurerm_resource_group.clinica_sec_rg.location
  resource_group_name = azurerm_resource_group.clinica_sec_rg.name
  sku                 = "PerGB2018"
  retention_in_days   = 90
}

# Control de Cumplimiento: Asignacion de Azure Policy para ISO 27001
resource "azurerm_resource_group_policy_assignment" "iso_27001" {
  name                 = "clinica-iso27001-audit"
  resource_group_id    = azurerm_resource_group.clinica_sec_rg.id
  policy_definition_id = "/providers/Microsoft.Authorization/policySetDefinitions/89c6cddc-1c73-4ac1-b19c-54d1a15a42f2"
  display_name         = "Auditoria ISO 27001 - Clinica"
}
