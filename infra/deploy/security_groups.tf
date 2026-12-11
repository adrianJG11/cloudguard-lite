# Security Group del Application Load Balancer (cara pública)
resource "aws_security_group" "alb" {
  name        = "${var.project_name}-alb-sg"
  description = "Permite trafico HTTP publico hacia el ALB y reenvio solo hacia ECS"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-alb-sg"
  }
}

# Security Group de las tareas ECS Fargate (aislado del exterior)
resource "aws_security_group" "ecs" {
  name        = "${var.project_name}-ecs-sg"
  description = "Acepta trafico en el puerto de la app unicamente desde el ALB"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-ecs-sg"
  }
}

# Regla 1: Internet -> ALB (puerto 80)
# trivy:ignore:AVD-AWS-0107 Entrada HTTP publica intencionada para la web del proyecto
resource "aws_vpc_security_group_ingress_rule" "alb_http_in" {
  security_group_id = aws_security_group.alb.id
  description       = "Permitir HTTP publico desde Internet hacia el ALB"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

# Regla 2: ALB -> ECS (solo hacia el SG de ECS en el puerto 8000)
resource "aws_vpc_security_group_egress_rule" "alb_to_ecs" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Permitir salida del ALB unicamente hacia ECS en el puerto de la app"
  referenced_security_group_id = aws_security_group.ecs.id
  ip_protocol                  = "tcp"
  from_port                    = var.app_port
  to_port                      = var.app_port
}

# Regla 3: ECS recibe trafico SOLO desde el SG del ALB en el puerto 8000
resource "aws_vpc_security_group_ingress_rule" "ecs_from_alb" {
  security_group_id            = aws_security_group.ecs.id
  description                  = "Aceptar trafico en el puerto de la app solo desde el ALB"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = var.app_port
  to_port                      = var.app_port
}

# Regla 4: ECS salida HTTPS (443) para descargar imagen de ECR y enviar logs a CloudWatch
# trivy:ignore:AVD-AWS-0104 Salida HTTPS 443 necesaria para pull desde ECR y CloudWatch sin VPC Endpoints (coste 0)
resource "aws_vpc_security_group_egress_rule" "ecs_https_out" {
  security_group_id = aws_security_group.ecs.id
  description       = "Permitir salida HTTPS (443) para ECR y CloudWatch Logs"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}
