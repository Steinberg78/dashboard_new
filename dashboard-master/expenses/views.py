from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required

# Create your views here.
from django.contrib import messages
from django.contrib.auth.models import User
from django.core.paginator import Paginator
import json
from django.http import JsonResponse

import datetime


def search_expenses(request):
    # Vue désactivée : modèles supprimés
    return JsonResponse([], safe=False)


@login_required(login_url='/authentication/login')
def index(request):
    # Vue désactivée : modèles supprimés
    return render(request, 'expenses/index.html', {})


@login_required(login_url='/authentication/login')
def add_expense(request):
    # Vue désactivée : modèles supprimés
    return render(request, 'expenses/add_expense.html', {})


@login_required(login_url='/authentication/login')
def expense_edit(request, id):
    # Vue désactivée : modèles supprimés
    return render(request, 'expenses/edit-expense.html', {})


def delete_expense(request, id):
    # Vue désactivée : modèles supprimés
    return redirect('expenses')


def expense_category_summary(request):
    todays_date = datetime.date.today()
    six_months_ago = todays_date-datetime.timedelta(days=30*6)
    expenses = Expense.objects.filter(owner=request.user,
                                      date__gte=six_months_ago, date__lte=todays_date)
    finalrep = {}

    def get_category(expense):
        return expense.category
    category_list = list(set(map(get_category, expenses)))

    def get_expense_category_amount(category):
        amount = 0
        filtered_by_category = expenses.filter(category=category)

        for item in filtered_by_category:
            amount += item.amount
        return amount

    for x in expenses:
        for y in category_list:
            finalrep[y] = get_expense_category_amount(y)

    return JsonResponse({'expense_category_data': finalrep}, safe=False)


def stats_view(request):
    return render(request, 'expenses/stats.html')
