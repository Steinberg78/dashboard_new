from django import forms

class ScanForm(forms.Form):
    SCAN_TYPE_CHOICES = [
        ('url', 'URL'),
        ('ip', 'IP Address'),
        ('file', 'File'),
    ]
    scan_type = forms.ChoiceField(choices=SCAN_TYPE_CHOICES, label="Type de scan")
    target = forms.CharField(max_length=255, label="Cible (URL ou IP)", required=False)
    file = forms.FileField(label="Fichier à analyser", required=False)

    def clean_file(self):
        file = self.cleaned_data.get('file')
        if file and file.size > 20 * 1024 * 1024:
            raise forms.ValidationError("Le fichier est trop volumineux (max 20 Mo).")
        return file
