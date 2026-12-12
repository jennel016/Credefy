from django.conf import settings


def node(request):
    info = settings.NODE_INFO[settings.NODE]
    return {'NODE': settings.NODE, 'NODE_NAME': info['name'], 'NODE_TYPE': info['type'],
            'NODE_CAN_ISSUE': info['can_issue']}
