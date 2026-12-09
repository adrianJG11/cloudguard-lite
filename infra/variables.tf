variable "aws_region" {
  description = "Región AWS donde se despliega la infraestructura"
  type        = string
  default     = "eu-north-1"
}

variable "project_name" {
  description = "Nombre base para nombrar y etiquetar recursos"
  type        = string
  default     = "cloudguard-lite"
}

variable "github_repo" {
  description = "Repositorio GitHub en formato owner/repo autorizado por OIDC"
  type        = string
  default     = "adrianJG11/cloudguard-lite"
}
