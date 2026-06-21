#ifndef SYSTEMCONTROLLER_H
#define SYSTEMCONTROLLER_H

#include <QObject>
#include <QTimer>
#include <QJsonObject>
#include <QJsonArray>

#include "BusClient.h"

class SystemController : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString protectionStatus READ protectionStatus NOTIFY dataChanged)
    Q_PROPERTY(bool cspVerified READ cspVerified NOTIFY dataChanged)
    Q_PROPERTY(int threatsToday READ threatsToday NOTIFY dataChanged)
    Q_PROPERTY(int uvmsDestroyed READ uvmsDestroyed NOTIFY dataChanged)
    Q_PROPERTY(int filesProtected READ filesProtected NOTIFY dataChanged)
    Q_PROPERTY(double cpuOverhead READ cpuOverhead NOTIFY dataChanged)
    Q_PROPERTY(double ramUsageMB READ ramUsageMB NOTIFY dataChanged)
    Q_PROPERTY(int mutationsToday READ mutationsToday NOTIFY dataChanged)
    Q_PROPERTY(QString uptime READ uptime NOTIFY dataChanged)
    Q_PROPERTY(QJsonArray recentEvents READ recentEvents NOTIFY dataChanged)
    Q_PROPERTY(QJsonArray activeUvms READ activeUvms NOTIFY dataChanged)
    Q_PROPERTY(QJsonObject deceptionStatus READ deceptionStatus NOTIFY dataChanged)
    Q_PROPERTY(QJsonObject mutationStatus READ mutationStatus NOTIFY dataChanged)
    Q_PROPERTY(bool isConnected READ isConnected NOTIFY dataChanged)
    Q_PROPERTY(QJsonObject resourceBreakdown READ resourceBreakdown NOTIFY dataChanged)
    Q_PROPERTY(QJsonObject sweepStatus READ sweepStatus NOTIFY dataChanged)

public:
    explicit SystemController(BusClient *bus, QObject *parent = nullptr);

    QString protectionStatus() const;
    bool cspVerified() const;
    int threatsToday() const;
    int uvmsDestroyed() const;
    int filesProtected() const;
    double cpuOverhead() const;
    double ramUsageMB() const;
    int mutationsToday() const;
    QString uptime() const;
    QJsonArray recentEvents() const;
    QJsonArray activeUvms() const;
    QJsonObject deceptionStatus() const;
    QJsonObject mutationStatus() const;
    bool isConnected() const;
    QJsonObject resourceBreakdown() const;
    QJsonObject sweepStatus() const;

    Q_INVOKABLE void refreshData();

signals:
    void dataChanged();

private:
    BusClient *m_bus;
    QTimer *m_timer;

    QString m_protectionStatus;
    bool m_cspVerified;
    int m_threatsToday;
    int m_uvmsDestroyed;
    int m_filesProtected;
    double m_cpuOverhead;
    double m_ramUsageMB;
    int m_mutationsToday;
    QString m_uptime;
    QJsonArray m_recentEvents;
    QJsonArray m_activeUvms;
    QJsonObject m_deceptionStatus;
    QJsonObject m_mutationStatus;
    QJsonObject m_resourceBreakdown;
    QJsonObject m_sweepStatus;
};

#endif
