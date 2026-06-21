#include "ShieldController.h"

ShieldController::ShieldController(BusClient *bus, QObject *parent)
    : QObject(parent), m_bus(bus)
{
    refreshData();
}

QJsonObject ShieldController::deceptionStatus() const { return m_deceptionStatus; }
QJsonObject ShieldController::mutationStatus() const { return m_mutationStatus; }
QJsonObject ShieldController::ganStatus() const { return m_ganStatus; }
QJsonArray ShieldController::canaryLog() const {
    return m_deceptionStatus["canary_access_log"].toArray();
}
QJsonArray ShieldController::mutationHistory() const {
    return m_mutationStatus["history"].toArray();
}
QJsonArray ShieldController::ganTrainingHistory() const {
    return m_ganStatus["training_history"].toArray();
}

void ShieldController::refreshData() {
    if (!m_bus || !m_bus->isConnected()) return;
    m_deceptionStatus = m_bus->getDeceptionStatus();
    m_mutationStatus = m_bus->getMutationStatus();
    m_ganStatus = m_bus->getGanStatus();
    emit dataChanged();
}

int ShieldController::rotateDecoys() {
    if (!m_bus) return -1;
    int result = m_bus->rotateDecoys();
    refreshData();
    return result;
}

int ShieldController::forceMutation() {
    if (!m_bus) return -1;
    int result = m_bus->forceMutation();
    refreshData();
    return result;
}

int ShieldController::startGanTraining() {
    if (!m_bus) return -1;
    int result = m_bus->startGanTraining();
    refreshData();
    return result;
}
