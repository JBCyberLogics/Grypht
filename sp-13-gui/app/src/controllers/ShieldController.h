#ifndef SHIELDCONTROLLER_H
#define SHIELDCONTROLLER_H

#include <QObject>
#include <QJsonObject>
#include <QJsonArray>

#include "BusClient.h"

class ShieldController : public QObject {
    Q_OBJECT
    Q_PROPERTY(QJsonObject deceptionStatus READ deceptionStatus NOTIFY dataChanged)
    Q_PROPERTY(QJsonObject mutationStatus READ mutationStatus NOTIFY dataChanged)
    Q_PROPERTY(QJsonObject ganStatus READ ganStatus NOTIFY dataChanged)
    Q_PROPERTY(QJsonArray canaryLog READ canaryLog NOTIFY dataChanged)
    Q_PROPERTY(QJsonArray mutationHistory READ mutationHistory NOTIFY dataChanged)
    Q_PROPERTY(QJsonArray ganTrainingHistory READ ganTrainingHistory NOTIFY dataChanged)

public:
    explicit ShieldController(BusClient *bus, QObject *parent = nullptr);

    QJsonObject deceptionStatus() const;
    QJsonObject mutationStatus() const;
    QJsonObject ganStatus() const;
    QJsonArray canaryLog() const;
    QJsonArray mutationHistory() const;
    QJsonArray ganTrainingHistory() const;

    Q_INVOKABLE void refreshData();
    Q_INVOKABLE int rotateDecoys();
    Q_INVOKABLE int forceMutation();
    Q_INVOKABLE int startGanTraining();

signals:
    void dataChanged();

private:
    BusClient *m_bus;
    QJsonObject m_deceptionStatus;
    QJsonObject m_mutationStatus;
    QJsonObject m_ganStatus;
};

#endif
