from django.urls import path

from .views import (
    AIAssistantView,
    ai_chat_view,
    ai_clear_chat_view,
    ai_execute_action_view,
    ai_health_view,
    ai_kb_reload_view,
    ai_risk_evaluate_view,
    ai_stage_risk_view,
)

app_name = 'ai_assistant'

urlpatterns = [
    path('', AIAssistantView.as_view(), name='index'),
    path('health/', ai_health_view, name='health'),
    path('chat/', ai_chat_view, name='chat'),
    path('clear-chat/', ai_clear_chat_view, name='clear_chat'),
    path('risk-evaluate/', ai_risk_evaluate_view, name='risk_evaluate'),
    path('stage-risk/', ai_stage_risk_view, name='stage_risk'),
    path('execute-action/', ai_execute_action_view, name='execute_action'),
    path('kb-reload/', ai_kb_reload_view, name='kb_reload'),
]
