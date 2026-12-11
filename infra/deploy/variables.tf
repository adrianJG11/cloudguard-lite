variable "aws_region" {
  description = "Región AWS donde se despliega la aplicación"
  type        = string
  default     = "eu-north-1"
}

variable "project_name" {
  description = "Nombre base para nombrar y etiquetar recursos"
  type        = string
  default     = "cloudguard-lite"
}

variable "vpc_cidr" {
  description = "Bloque CIDR de la VPC"
  type        = string
  default     = "10.0.0.0/16"
}

variable "app_port" {
  description = "Puerto en el que escucha FastAPI/uvicorn dentro del contenedor"
  type        = number
  default     = 8000
}
