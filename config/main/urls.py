from django.contrib import admin
from django.urls import path
from main import views

urlpatterns = [
    path('admin/', admin.site.urls),

    path('', views.sessions_list, name='sessions_list'),
    path('api/live-profile/', views.live_profile, name='live_profile'),
    path('api/anomaly-baseline/', views.anomaly_baseline, name='anomaly_baseline'),

    path('session/<int:session_id>/', views.session_detail, name='session_detail'),
]