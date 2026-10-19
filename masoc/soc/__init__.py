"""Operational, analyst-in-the-loop SOC: approval queue, audit, actuation, dashboard.

T-HITL-1/2 (queue + actuation-mode decision), T-OBS-1 (tamper-evident audit + metrics),
T-ACT-1 (human-gated guarded execute), T-DASH-1 (dashboard view). Framework-free; sits
around the pipeline decision, which stays decision-only by default.
"""
from .queue import ApprovalQueue, ApprovalItem, ActuationMode, ItemStatus, provenance_status
from .audit import AuditLog, AuditEntry, operational_metrics
from .actuation import actuate
from .service import OperationalSOC
from .dashboard import render_dashboard_html, render_queue_tbody, queue_data
from .feedback import AllowlistStore, AllowlistKey

__all__ = ["ApprovalQueue", "ApprovalItem", "ActuationMode", "ItemStatus", "provenance_status",
           "AuditLog", "AuditEntry", "operational_metrics", "actuate", "OperationalSOC",
           "render_dashboard_html", "render_queue_tbody", "queue_data",
           "AllowlistStore", "AllowlistKey"]
