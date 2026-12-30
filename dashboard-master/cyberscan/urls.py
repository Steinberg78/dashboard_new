from django.urls import path
from . import views

app_name = 'cyberscan'

urlpatterns = [
    path('scan/', views.scan_view, name='scan'),
    path('scan/results/<int:scan_id>/', views.scan_results_view, name='scan_results'),
    path('scan/results/<int:scan_id>/export_csv/', views.export_scan_csv, name='export_scan_csv'),
    path('vulnscan/', views.vulnscan_view, name='vulnscan'),  
    path('history/scans/', views.scan_history_view, name='scan_history'),
    path('history/vulnerabilities/', views.vulnerability_history_view, name='vulnerability_history'),
    path('vulnscan/<int:scan_id>/', views.vulnerability_scan_detail_view, name='vulnerability_scan_detail'),
]
