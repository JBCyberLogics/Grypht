#include "SettingsController.h"

SettingsController::SettingsController(BusClient *bus, QObject *parent)
    : QObject(parent), m_bus(bus), m_currentSection("general")
{
    refreshConfig();
}

QString SettingsController::currentSection() const { return m_currentSection; }
void SettingsController::setCurrentSection(const QString &section) {
    m_currentSection = section;
    emit sectionChanged();
}
QJsonObject SettingsController::generalConfig() const { return m_generalConfig; }
QJsonObject SettingsController::cloudConfig() const { return m_cloudConfig; }
QJsonObject SettingsController::notificationsConfig() const { return m_notificationsConfig; }
QJsonObject SettingsController::sweepConfig() const { return m_sweepConfig; }
QJsonObject SettingsController::integrationsConfig() const { return m_integrationsConfig; }
QJsonObject SettingsController::updateStatus() const { return m_updateStatus; }
QJsonArray SettingsController::whitelist() const { return m_whitelist; }
QJsonObject SettingsController::systemInfo() const { return m_systemInfo; }

void SettingsController::refreshConfig() {
    if (!m_bus || !m_bus->isConnected()) return;
    m_generalConfig = m_bus->getConfig("general");
    m_cloudConfig = m_bus->getConfig("cloud");
    m_notificationsConfig = m_bus->getConfig("notifications");
    m_sweepConfig = m_bus->getConfig("sweep");
    m_integrationsConfig = m_bus->getConfig("integrations");
    m_whitelist = m_bus->getConfig("whitelist")["value"].toArray();
    m_systemInfo = m_bus->getSystemState();
    emit configChanged();
}

int SettingsController::saveConfig(const QString &key, const QString &value) {
    if (!m_bus) return -1;
    int result = m_bus->setConfig(key, value);
    refreshConfig();
    return result;
}

void SettingsController::checkUpdates() {
    if (!m_bus || !m_bus->isConnected()) return;
    m_updateStatus = m_bus->checkForUpdates();
    emit updateChanged();
}

int SettingsController::installUpdate() {
    if (!m_bus) return -1;
    int result = m_bus->installUpdate();
    checkUpdates();
    return result;
}

int SettingsController::exportDiagnostics(const QString &path) {
    if (!m_bus) return -1;
    return m_bus->exportDiagnostics(path);
}
