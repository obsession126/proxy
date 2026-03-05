from django.contrib import admin
from django.urls import path
from main import views

urlpatterns = [
    path('admin/', admin.site.urls),

    path('', views.sessions_list),

    path('session/<int:session_id>/', views.session_detail),
]