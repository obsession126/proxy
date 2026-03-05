from django.shortcuts import render, get_object_or_404
from .models import UserSession


def sessions_list(request):

    sessions = UserSession.objects.order_by("-start_ts")[:50]

    data = []

    for s in sessions:

        if s.total_events > 150:
            status = "active"
        elif s.total_events > 50:
            status = "medium"
        else:
            status = "inactive"

        data.append({
            "id": s.session_id,
            "ip": s.last_ip,
            "events": s.total_events,
            "status": status
        })

    return render(request, "sessions.html", {"sessions": data})


def session_detail(request, session_id):
    s = get_object_or_404(UserSession, session_id=session_id)

    data = {
        "ip": s.last_ip,
        "ftime": s.ftime,
        "fcircadian": s.fcircadian,
        "fmethod": s.fmethod,
        "flen": s.flen,

        "host_entropy": s.host_entropy,
        "num_unique_hosts": s.num_unique_hosts,

        "ua_entropy": s.ua_entropy,
        "num_unique_ua": s.num_unique_ua,

        "uri_entropy": s.uri_entropy,
        "num_unique_uris": s.num_unique_uris,

        "lang_entropy": s.lang_entropy,
        "num_unique_langs": s.num_unique_langs
    }
    data["fcircadian_scaled"] = [v * 100 for v in data["fcircadian"]]

    return render(request, "detail.html", {"data": data})