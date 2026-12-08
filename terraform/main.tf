terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project_id" { type = string }
variable "region" {
  type    = string
  default = "us-central1"
}
variable "container_image" {
  type    = string
  default = "us-docker.pkg.dev/cloudrun/container/hello"
}
variable "webhook_secret_bootstrap_value" {
  type      = string
  sensitive = true
  default   = "bootstrap-rotate-in-secret-manager"
}

provider "google" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
  billing_project       = var.project_id
}

locals {
  services = [
    "iam.googleapis.com",
    "aiplatform.googleapis.com",
    "run.googleapis.com",
    "firestore.googleapis.com",
    "secretmanager.googleapis.com",
    "dlp.googleapis.com",
    "cloudtrace.googleapis.com",
  ]
}

resource "google_project_service" "required" {
  for_each           = toset(local.services)
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "agent_sa" {
  account_id   = "cloudguardia-agent-sa"
  display_name = "CloudGuardia ADK Runtime SA"
  depends_on   = [google_project_service.required]
}

resource "google_project_iam_member" "least_privilege" {
  for_each = toset([
    "roles/aiplatform.user",
    "roles/datastore.user",
    "roles/dlp.user",
    "roles/cloudtrace.agent",
    "roles/secretmanager.secretAccessor",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.agent_sa.email}"
}

resource "google_firestore_database" "adr_memory" {
  name        = "(default)"
  location_id = var.region
  type        = "FIRESTORE_NATIVE"
  depends_on  = [google_project_service.required]
}

resource "google_secret_manager_secret" "git_webhook" {
  secret_id = "cloudguardia-git-webhook-token"
  replication {
    auto {}
  }
  depends_on = [google_project_service.required]
}

resource "google_secret_manager_secret_version" "git_webhook_initial" {
  secret      = google_secret_manager_secret.git_webhook.id
  secret_data = var.webhook_secret_bootstrap_value
  lifecycle {
    ignore_changes = [secret_data]
  }
}

resource "google_cloud_run_v2_service" "cloudguardia" {
  name                = "cloudguardia-agent"
  location            = var.region
  deletion_protection = false

  template {
    service_account = google_service_account.agent_sa.email
    containers {
      image = var.container_image
      env {
        name  = "GOOGLE_GENAI_USE_VERTEXAI"
        value = "TRUE"
      }
      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GOOGLE_CLOUD_LOCATION"
        value = "global"
      }
      env {
        name  = "CLOUDGUARDIA_USE_FIRESTORE"
        value = "true"
      }
      env {
        name  = "CLOUDGUARDIA_ENABLE_CLOUD_DLP"
        value = "true"
      }
      env {
        name = "SECRET_CLOUDGUARDIA_GIT_WEBHOOK_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.git_webhook.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  depends_on = [
    google_project_iam_member.least_privilege,
    google_secret_manager_secret_version.git_webhook_initial,
  ]
}
