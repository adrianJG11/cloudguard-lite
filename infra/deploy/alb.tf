# Application Load Balancer publico en las 2 subredes
# trivy:ignore:AVD-AWS-0053 ALB publico intencionado para servir la interfaz web del proyecto
resource "aws_lb" "app" {
  name                       = "${var.project_name}-alb"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = aws_subnet.public[*].id
  drop_invalid_header_fields = true

  tags = {
    Name = "${var.project_name}-alb"
  }
}

# Target Group apuntando al puerto 8000 de las tareas Fargate (target_type = "ip")
resource "aws_lb_target_group" "app" {
  name        = "${var.project_name}-tg"
  port        = var.app_port
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.main.id

  health_check {
    enabled             = true
    path                = "/health"
    protocol            = "HTTP"
    matcher             = "200"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = {
    Name = "${var.project_name}-tg"
  }
}

# Listener HTTP puerto 80 (en produccion con dominio propio: redireccion 80 -> 443 con ACM)
# trivy:ignore:AVD-AWS-0054 Demo efimera sin dominio propio ni certificado ACM (coste 0)
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

output "app_url" {
  description = "URL publica del Application Load Balancer"
  value       = "http://${aws_lb.app.dns_name}"
}
