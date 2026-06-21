#include "SystemController.h"

SystemController::SystemController(BusClient *bus, QObject *parent)
    : QObject(parent), m_bus(bus), m_timer(new QTimer(this))
{
    connect(m_timer, &QTimer::timeout, this, &SystemController::refreshData);
    m_timer->start(2000);
    refreshData();
}

QString SystemController::protectionStatus() const { return m_protectionStatus; }
bool SystemController::cspVerified() const { return m_cspVerified; }
int SystemController::threatsToday() const { return m_threatsToday; }
int SystemController::uvmsDestroyed() const { return m_uvmsDestroyed; }
int SystemController::filesProtected() const { return m_filesProtected; }
double SystemController::cpuOverhead() const { return m_cpuOverhead; }
double SystemController::ramUsageMB() const { return m_ramUsageMB; }
int SystemController::mutationsToday() const { return m_mutationsToday; }
QString SystemController::uptime() const { return m_uptime; }
QJsonArray SystemController::recentEvents() const { return m_recentEvents; }
QJsonArray SystemController::activeUvms() const { return m_activeUvms; }
QJsonObject SystemController::deceptionStatus() const { return m_deceptionStatus; }
QJsonObject SystemController::mutationStatus() const { return m_mutationStatus; }
bool SystemController::isConnected() const { return m_bus ? m_bus->isConnected() : false; }
QJsonObject SystemController::resourceBreakdown() const { return m_resourceBreakdown; }
QJsonObject SystemController::sweepStatus() const { return m_sweepStatus; }

void SystemController::refreshData() {
    if (!m_bus || !m_bus->isConnected()) return;

    QJsonObject state = m_bus->getSystemState();
    m_protectionStatus = state["protection_status"].toString();
    m_cspVerified = state["csp_verified"].toBool();
    m_threatsToday = state["threats_today"].toInt();
    m_uvmsDestroyed = state["uvms_destroyed"].toInt();
    m_filesProtected = state["files_protected"].toInt();
    m_cpuOverhead = state["cpu_overhead_percent"].toDouble();
    m_ramUsageMB = state["ram_usage_mb"].toDouble();
    m_uptime = QString::number(state["uptime_seconds"].toInt() / 3600) + "h "
             + QString::number((state["uptime_seconds"].toInt() % 3600) / 60) + "m";

    m_recentEvents = m_bus->getThreats(5, 0, "", "", "");
    m_activeUvms = m_bus->getUvmStatus();
    m_deceptionStatus = m_bus->getDeceptionStatus();
    m_mutationStatus = m_bus->getMutationStatus();

    QJsonObject mutation = m_bus->getMutationStatus();
    m_mutationsToday = mutation["mutations_today"].toInt();

    m_resourceBreakdown = m_bus->getResourceBreakdown();
    m_sweepStatus = QJsonObject(); // from orchestrator sweep endpoint

    emit dataChanged();
}
