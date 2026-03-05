from django.db import models
import json


class SafeJSONField(models.JSONField):
    def from_db_value(self, value, expression, connection):
        if value is None:
            return value

        if isinstance(value, (list, dict)):
            return value

        try:
            return json.loads(value)
        except Exception:
            return value


class UserSession(models.Model):

    session_id = models.AutoField(primary_key=True)

    user_id = models.CharField(max_length=128)

    start_ts = models.DateTimeField()
    end_ts = models.DateTimeField()

    ips = SafeJSONField(null=True, blank=True)
    last_ip = models.GenericIPAddressField()

    total_events = models.IntegerField()

    ftime = SafeJSONField(null=True, blank=True)
    fcircadian = SafeJSONField(null=True, blank=True)
    fmethod = SafeJSONField(null=True, blank=True)
    flen = SafeJSONField(null=True, blank=True)

    host_entropy = models.FloatField()
    num_unique_hosts = models.IntegerField()

    ua_entropy = models.FloatField()
    num_unique_ua = models.IntegerField()

    uri_entropy = models.FloatField()
    num_unique_uris = models.IntegerField()

    lang_entropy = models.FloatField()
    num_unique_langs = models.IntegerField()

    class Meta:
        db_table = "user_sessions"
        managed = False