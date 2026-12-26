from __future__ import annotations
from typing import Any

def build_continuity_runbook(health: dict[str,Any], internet_available: bool, incident_active: bool) -> dict[str,Any]:
    """Build a conservative operator checklist; never executes operational actions."""
    actions=[]
    if not internet_available:
        actions += [
          {"priority":"high","step":"Подтвердить локальную доступность рабочих мест и локальной базы.","owner":"ИТ / дежурный администратор"},
          {"priority":"high","step":"Не менять массово сетевую конфигурацию во время инцидента.","owner":"ИТ / руководитель смены"},
          {"priority":"normal","step":"Фиксировать локальные операции и время событий.","owner":"Диспетчер"}]
    if incident_active:
        actions += [
          {"priority":"critical","step":"Ограничить затронутый демонстрационный контур; не подключать неизвестные носители.","owner":"Ответственный за ИБ"},
          {"priority":"high","step":"Сохранить журналы и определить последнюю заведомо исправную контрольную точку.","owner":"ИТ / ответственный за ИБ"},
          {"priority":"high","step":"Восстанавливать данные только после проверки выбранной контрольной точки.","owner":"ИТ / владелец данных"}]
    if health.get("status")!="healthy":
        actions.append({"priority":"high","step":"Разобрать предупреждения диагностики до объявления системы штатной.","owner":"ИТ / администратор"})
    if not actions:
        actions.append({"priority":"normal","step":"Проверить актуальность резервной копии и контакты дежурной смены.","owner":"Дежурный администратор"})
    return {"title":"План непрерывности — локальная демонстрация","mode":"CHECKLIST_ONLY","automatic_actions":False,"actions":actions,"notice":"Учебный список. Он не переключает сеть, не изолирует оборудование и не заменяет утверждённый регламент."}
