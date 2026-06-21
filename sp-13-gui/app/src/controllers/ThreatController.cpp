#include "ThreatController.h"

ThreatController::ThreatController(BusClient *bus, QObject *parent)
    : QObject(parent), m_bus(bus), m_currentPage(0), m_totalPages(1), m_pageSize(20)
{
    refreshThreats();
}

QJsonArray ThreatController::threats() const { return m_threats; }
QJsonObject ThreatController::threatDetail() const { return m_threatDetail; }
int ThreatController::currentPage() const { return m_currentPage; }
int ThreatController::totalPages() const { return m_totalPages; }
QString ThreatController::severityFilter() const { return m_severityFilter; }
QString ThreatController::typeFilter() const { return m_typeFilter; }
QString ThreatController::searchQuery() const { return m_searchQuery; }
QJsonObject ThreatController::threatStats() const { return m_threatStats; }

void ThreatController::refreshThreats() {
    if (!m_bus || !m_bus->isConnected()) return;
    uint32_t offset = m_currentPage * m_pageSize;
    m_threats = m_bus->getThreats(m_pageSize, offset,
        m_severityFilter, m_typeFilter, m_searchQuery);

    QJsonObject stats;
    stats["total"] = m_threats.size();
    stats["critical"] = 0;
    stats["high"] = 0;
    stats["medium"] = 0;
    stats["low"] = 0;
    for (const auto &t : m_threats) {
        QString sev = t.toObject()["severity"].toString();
        if (sev == "critical") stats["critical"] = stats["critical"].toInt() + 1;
        else if (sev == "high") stats["high"] = stats["high"].toInt() + 1;
        else if (sev == "medium") stats["medium"] = stats["medium"].toInt() + 1;
        else if (sev == "low") stats["low"] = stats["low"].toInt() + 1;
    }
    m_threatStats = stats;
    emit threatsChanged();
    emit statsChanged();
}

void ThreatController::loadPage(int page) {
    m_currentPage = page;
    refreshThreats();
    emit pageChanged();
}

void ThreatController::setSeverityFilter(const QString &severity) {
    m_severityFilter = severity;
    m_currentPage = 0;
    refreshThreats();
    emit filtersChanged();
}

void ThreatController::setTypeFilter(const QString &type) {
    m_typeFilter = type;
    m_currentPage = 0;
    refreshThreats();
    emit filtersChanged();
}

void ThreatController::setSearchQuery(const QString &query) {
    m_searchQuery = query;
    m_currentPage = 0;
    refreshThreats();
    emit filtersChanged();
}

void ThreatController::showThreatDetail(const QString &threatId) {
    if (!m_bus || !m_bus->isConnected()) return;
    m_threatDetail = m_bus->getThreatDetail(threatId);
    emit detailChanged();
}
