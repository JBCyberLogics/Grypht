#ifndef BUSCLIENT_H
#define BUSCLIENT_H

#include <QObject>
#include <QString>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QLibrary>

class BusClient : public QObject {
    Q_OBJECT
public:
    explicit BusClient(QObject *parent = nullptr);
    ~BusClient();

    Q_INVOKABLE bool connectToBus(const QString &socketPath);
    Q_INVOKABLE void disconnectFromBus();
    Q_INVOKABLE bool isConnected() const;

    Q_INVOKABLE QJsonObject getSystemState();
    Q_INVOKABLE QJsonArray getThreats(uint32_t limit, uint32_t offset, const QString &severity, const QString &type, const QString &query);
    Q_INVOKABLE QJsonObject getThreatDetail(const QString &threatId);
    Q_INVOKABLE QJsonArray getUvmStatus();
    Q_INVOKABLE QJsonObject getDeceptionStatus();
    Q_INVOKABLE QJsonObject getMutationStatus();
    Q_INVOKABLE QJsonObject getGanStatus();
    Q_INVOKABLE QJsonObject getResourceBreakdown();
    Q_INVOKABLE int startSweep(bool full);
    Q_INVOKABLE int stopSweep();
    Q_INVOKABLE int pauseProtection(uint32_t minutes);
    Q_INVOKABLE int resumeProtection();
    Q_INVOKABLE int rotateDecoys();
    Q_INVOKABLE int forceMutation();
    Q_INVOKABLE int startGanTraining();
    Q_INVOKABLE QJsonObject getConfig(const QString &key);
    Q_INVOKABLE int setConfig(const QString &key, const QString &value);
    Q_INVOKABLE int exportForensicReport(const QString &threatId, const QString &path);
    Q_INVOKABLE int exportDiagnostics(const QString &path);
    Q_INVOKABLE QJsonObject checkForUpdates();
    Q_INVOKABLE int installUpdate();

private:
    using ConnectFn = int (*)(const char*);
    using DisconnectFn = void (*)(int);
    using GetSystemStateFn = char* (*)(int);
    using GetThreatsFn = char* (*)(int, uint32_t, uint32_t, const char*, const char*, const char*);
    using GetThreatDetailFn = char* (*)(int, const char*);
    using GetUvmStatusFn = char* (*)(int);
    using GetDeceptionStatusFn = char* (*)(int);
    using GetMutationStatusFn = char* (*)(int);
    using GetGanStatusFn = char* (*)(int);
    using GetResourceBreakdownFn = char* (*)(int);
    using StartStopFn = int (*)(int);
    using StartSweepFn = int (*)(int, int);
    using PauseProtectionFn = int (*)(int, uint32_t);
    using GetConfigFn = char* (*)(int, const char*);
    using SetConfigFn = int (*)(int, const char*, const char*);
    using ExportFn = int (*)(int, const char*, const char*);
    using ExportDiagFn = int (*)(int, const char*);
    using FreeStringFn = void (*)(char*);

    QLibrary m_lib;
    int m_handle;
    bool m_connected;

    ConnectFn m_connect;
    DisconnectFn m_disconnect;
    GetSystemStateFn m_getSystemState;
    GetThreatsFn m_getThreats;
    GetThreatDetailFn m_getThreatDetail;
    GetUvmStatusFn m_getUvmStatus;
    GetDeceptionStatusFn m_getDeceptionStatus;
    GetMutationStatusFn m_getMutationStatus;
    GetGanStatusFn m_getGanStatus;
    GetResourceBreakdownFn m_getResourceBreakdown;
    StartSweepFn m_startSweep;
    StartStopFn m_stopSweep;
    StartStopFn m_resumeProtection;
    StartStopFn m_rotateDecoys;
    StartStopFn m_forceMutation;
    StartStopFn m_startGanTraining;
    StartStopFn m_installUpdate;
    PauseProtectionFn m_pauseProtection;
    GetConfigFn m_getConfig;
    SetConfigFn m_setConfig;
    ExportFn m_exportForensicReport;
    ExportDiagFn m_exportDiagnostics;
    GetSystemStateFn m_checkForUpdates;
    FreeStringFn m_freeString;

    QJsonObject parseJson(char *jsonStr);
    QJsonArray parseJsonArray(char *jsonStr);
    int doAction(int result);
    QString socketPath;
};

#endif
