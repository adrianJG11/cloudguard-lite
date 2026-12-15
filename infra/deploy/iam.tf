# Datos dinamicos de la cuenta y del repo ECR creado en infra/ (sin hardcodear Account IDs)
data "aws_caller_identity" "current" {}

data "aws_ecr_repository" "app" {
  name = var.project_name
}

# Politica de confianza: solo el servicio ECS Tasks de esta misma cuenta puede asumir los roles
data "aws_iam_policy_document" "ecs_tasks_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

# 1) Task Execution Role: lo usa el agente de Fargate para descargar la imagen de ECR y enviar logs
resource "aws_iam_role" "ecs_execution" {
  name               = "${var.project_name}-ecs-execution-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

data "aws_iam_policy_document" "ecs_execution_permissions" {
  statement {
    sid       = "ECRAuthToken"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid    = "ECRPullOnlyProjectRepo"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage",
    ]
    resources = [data.aws_ecr_repository.app.arn]
  }

  statement {
    sid    = "CloudWatchLogsWrite"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/ecs/${var.project_name}:*",
    ]
  }
}

resource "aws_iam_role_policy" "ecs_execution" {
  name   = "${var.project_name}-ecs-execution-policy"
  role   = aws_iam_role.ecs_execution.id
  policy = data.aws_iam_policy_document.ecs_execution_permissions.json
}

# 2) Task Role: identidad del codigo Python/Trivy dentro del contenedor (0 permisos AWS por defecto)
resource "aws_iam_role" "ecs_task" {
  name               = "${var.project_name}-ecs-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

output "ecs_execution_role_arn" {
  description = "ARN del Execution Role (Fargate pull ECR + CloudWatch Logs)"
  value       = aws_iam_role.ecs_execution.arn
}

output "ecs_task_role_arn" {
  description = "ARN del Task Role (identidad de la app, minimo privilegio sin permisos AWS)"
  value       = aws_iam_role.ecs_task.arn
}
