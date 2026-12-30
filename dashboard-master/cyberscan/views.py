import csv
from django.http import HttpResponse
from django.contrib.auth.decorators import login_required
@login_required
def export_scan_csv(request, scan_id):
    scan = Scan.objects.get(id=scan_id, user=request.user)
    resultats = scan.results.all()
    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = f'attachment; filename="scan_{scan_id}_results.csv"'
    writer = csv.writer(response)
    writer.writerow(['Type de scan', 'Cible', 'Date', 'Gravité', 'Résumé', 'Détails'])
    for resultat in resultats:
        gravite = request.POST.get(f'gravite-{resultat.id}', 'Non défini')
        details = resultat.details if isinstance(resultat.details, str) else str(resultat.details)
        writer.writerow([
            scan.get_scan_type_display(),
            scan.target,
            scan.created_at,
            gravite,
            resultat.summary,
            details
        ])
    return response
from django.shortcuts import get_object_or_404, render, redirect
from django.contrib.auth.decorators import login_required
from .forms import ScanForm
from .models import Scan, Resultat, Recommandation, VulnerabilityScan
from django.conf import settings
import requests
from .ml_reco import analyse_scan_ml

@login_required
def scan_view(request):
    if request.method == 'POST':
        form = ScanForm(request.POST, request.FILES)
        if form.is_valid():
            scan_type = form.cleaned_data['scan_type']
            target = form.cleaned_data['target']
            file = form.cleaned_data['file'] if 'file' in request.FILES else None
            scan = Scan.objects.create(user=request.user, scan_type=scan_type, target=target or (file.name if file else ''))
           
            vt_api_key = getattr(settings, 'VIRUSTOTAL_API_KEY', None)
            vt_result = None
            if vt_api_key:
                headers = {'x-apikey': vt_api_key}
                try:
                    if scan_type == 'url':
                        vt_url = 'https://www.virustotal.com/api/v3/urls'
                        resp = requests.post(vt_url, data={'url': target}, headers=headers, timeout=10)
                        vt_result = resp.json()
                    elif scan_type == 'ip':
                        vt_url = f'https://www.virustotal.com/api/v3/ip_addresses/{target}'
                        resp = requests.get(vt_url, headers=headers, timeout=10)
                        vt_result = resp.json()
                    elif scan_type == 'file' and file:
                        vt_url = 'https://www.virustotal.com/api/v3/files'
                        resp = requests.post(vt_url, files={'file': file}, headers=headers, timeout=10)
                        vt_result = resp.json()
                except requests.exceptions.Timeout:
                    vt_result = {'error': 'La connexion à VirusTotal a expiré. Veuillez réessayer plus tard.'}
                except requests.exceptions.RequestException as e:
                    vt_result = {'error': f'Erreur de connexion à VirusTotal : {str(e)}'}
            if not vt_api_key:
                scan.status = 'unavailable'
            elif isinstance(vt_result, dict) and 'error' in vt_result:
                scan.status = 'failed'
            else:
                scan.status = 'completed'
            scan.save(update_fields=['status'])
            Resultat.objects.create(scan=scan, summary='Scan terminé', details=vt_result)
            return redirect('cyberscan:scan_results', scan_id=scan.id)
    else:
        form = ScanForm()
    return render(request, 'cyberscan/scan.html', {'form': form})

@login_required
def scan_results_view(request, scan_id):
    scan = Scan.objects.get(id=scan_id, user=request.user)
    resultats = scan.results.all()
    #  les résultats détaillés  d'analyse VirusTotal
    vt_api_key = getattr(settings, 'VIRUSTOTAL_API_KEY', None)
    import time
    for resultat in resultats:
        details = resultat.details
        resultat.vt_report_error = None
        # Récupération du rapport
        if details and isinstance(details, dict) and 'data' in details and 'links' in details['data']:
            analysis_url = details['data']['links'].get('self')
            if analysis_url and vt_api_key:
                try:
                    headers = {'x-apikey': vt_api_key}
                    max_attempts = 10
                    for attempt in range(max_attempts):
                        resp = requests.get(analysis_url, headers=headers, timeout=30)
                        vt_report = resp.json()
                        
                        if vt_report.get('data', {}).get('attributes', {}).get('status') == 'completed':
                            break
                        time.sleep(2)
                    if 'error' in vt_report:
                        resultat.vt_report = None
                        resultat.vt_report_error = vt_report['error'].get('message', 'Erreur inconnue lors de la récupération du rapport VirusTotal.')
                    elif vt_report.get('data', {}).get('attributes', {}).get('status') == 'completed':
                        resultat.vt_report = vt_report
                    else:
                        resultat.vt_report = None
                        resultat.vt_report_error = "Le rapport VirusTotal n'est pas disponible après plusieurs tentatives. Veuillez réessayer plus tard."
                except requests.exceptions.Timeout:
                    resultat.vt_report = None
                    resultat.vt_report_error = "Le délai d'attente pour VirusTotal est dépassé. Veuillez réessayer plus tard."
                except Exception as e:
                    resultat.vt_report = None
                    resultat.vt_report_error = f"Erreur lors de la récupération du rapport VirusTotal : {str(e)}"
        else:
            resultat.vt_report = None
            resultat.vt_report_error = None

        # ML
        stats = None
        if resultat.vt_report and 'data' in resultat.vt_report and 'attributes' in resultat.vt_report['data']:
            stats = resultat.vt_report['data']['attributes'].get('stats')
        elif details and isinstance(details, dict) and 'data' in details and 'attributes' in details['data']:
            stats = details['data']['attributes'].get('stats')
        if stats:
            resultat.ml_reco = analyse_scan_ml(stats)
        else:
            resultat.ml_reco = "Aucune statistique disponible pour l'analyse automatique."
    return render(request, 'cyberscan/scan_results.html', {'scan': scan, 'resultats': resultats})
from django.shortcuts import render
import requests

@login_required
def scan_history_view(request):
    scans = Scan.objects.filter(user=request.user).order_by('-created_at')
    return render(request, 'cyberscan/scan_history.html', {'scans': scans})


@login_required
def vulnerability_history_view(request):
    scans = VulnerabilityScan.objects.filter(user=request.user).order_by('-created_at')
    return render(request, 'cyberscan/vulnerability_history.html', {'scans': scans})


@login_required
def vulnscan_view(request):
    if request.method == 'POST':
        cible = request.POST.get('cible', '').strip()
        scan = VulnerabilityScan.objects.create(user=request.user, target=cible, status='running')
        try:
            zap_api = getattr(settings, 'ZAP_API_URL', 'http://localhost:8080').rstrip('/')
            api_key = getattr(settings, 'ZAP_API_KEY', '')
            params = {'url': cible}
            if api_key:
                params['apikey'] = api_key
            spider_response = requests.get(f'{zap_api}/JSON/spider/action/scan/', params=params, timeout=10)
            spider_response.raise_for_status()
            spider_scan_id = spider_response.json().get('scan')
            active_response = requests.get(f'{zap_api}/JSON/ascan/action/scan/', params=params, timeout=10)
            active_response.raise_for_status()
            active_scan_id = active_response.json().get('scan')
            scan.spider_scan_id = str(spider_scan_id or '')
            scan.active_scan_id = str(active_scan_id or '')
            if not scan.spider_scan_id or not scan.active_scan_id:
                scan.status = 'failed'
                scan.error = 'Le scanner n’a pas retourné les identifiants des analyses.'
            scan.save(update_fields=['spider_scan_id', 'active_scan_id', 'status', 'error'])
        except (requests.RequestException, ValueError) as error:
            scan.status = 'failed'
            scan.error = f'Impossible de communiquer avec OWASP ZAP : {error}'
            scan.save(update_fields=['status', 'error'])
        return redirect('cyberscan:vulnerability_scan_detail', scan_id=scan.id)
    return render(request, 'cyberscan/vulnscan.html')


@login_required
def vulnerability_scan_detail_view(request, scan_id):
    scan = get_object_or_404(VulnerabilityScan, id=scan_id, user=request.user)
    if scan.status in ('pending', 'running') and scan.active_scan_id:
        zap_api = getattr(settings, 'ZAP_API_URL', 'http://localhost:8080').rstrip('/')
        api_key = getattr(settings, 'ZAP_API_KEY', '')
        params = {'scanId': scan.active_scan_id}
        if api_key:
            params['apikey'] = api_key
        try:
            status_response = requests.get(f'{zap_api}/JSON/ascan/view/status/', params=params, timeout=10)
            status_response.raise_for_status()
            completed = int(status_response.json().get('status', 0)) >= 100

            alert_params = {'baseurl': scan.target, 'start': 0, 'count': 1000}
            if api_key:
                alert_params['apikey'] = api_key
            alerts_response = requests.get(f'{zap_api}/JSON/core/view/alerts/', params=alert_params, timeout=10)
            alerts_response.raise_for_status()
            scan.alerts = alerts_response.json().get('alerts', [])
            if completed:
                scan.status = 'completed'
            scan.save(update_fields=['alerts', 'status'])
        except (requests.RequestException, ValueError) as error:
            scan.error = f'Impossible de récupérer les résultats OWASP ZAP : {error}'
            scan.save(update_fields=['error'])
    return render(request, 'cyberscan/vulnerability_scan_detail.html', {'scan': scan})
