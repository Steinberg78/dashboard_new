from django.db import models
from django.contrib.auth.models import User

class Scan(models.Model):
    SCAN_TYPE_CHOICES = [
        ('url', 'URL'),
        ('ip', 'IP Address'),
        ('file', 'File'),
    ]
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    scan_type = models.CharField(max_length=10, choices=SCAN_TYPE_CHOICES)
    target = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=50, default='pending')

class Resultat(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name='results')
    summary = models.TextField()
    details = models.JSONField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

class Recommandation(models.Model):
    resultat = models.ForeignKey(Resultat, on_delete=models.CASCADE, related_name='recommandations')
    text = models.TextField()
    is_applied = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

class VulnerabilityScan(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='vulnerability_scans')
    target = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=50, default='pending')
    spider_scan_id = models.CharField(max_length=100, blank=True)
    active_scan_id = models.CharField(max_length=100, blank=True)
    alerts = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True)
