#ifndef THREATCONTROLLER_H
#define THREATCONTROLLER_H

#include <QObject>
#include <QJsonObject>
#include <QJsonArray>

#include "BusClient.h"

class ThreatController : public QObject {
    Q_OBJECT
    Q_PROPERTY(QJsonArray threats READ threats NOTIFY threatsChanged)
    Q_PROPERTY(QJsonObject threatDetail READ threatDetail NOTIFY detailChanged)
    Q_PROPERTY(int currentPage READ currentPage NOTIFY pageChanged)
    Q_PROPERTY(int totalPages READ totalPages NOTIFY pageChanged)
    Q_PROPERTY(QString severityFilter READ severityFilter NOTIFY filtersChanged)
    Q_PROPERTY(QString typeFilter READ typeFilter NOTIFY filtersChanged)
    Q_PROPERTY(QString searchQuery READ searchQuery NOTIFY filtersChanged)
    Q_PROPERTY(QJsonObject threatStats READ threatStats NOTIFY statsChanged)

public:
    explicit ThreatController(BusClient *bus, QObject *parent = nullptr);

    QJsonArray threats() const;
    QJsonObject threatDetail() const;
    int currentPage() const;
    int totalPages() const;
    QString severityFilter() const;
    QString typeFilter() const;
    QString searchQuery() const;
    QJsonObject threatStats() const;

    Q_INVOKABLE void refreshThreats();
    Q_INVOKABLE void loadPage(int page);
    Q_INVOKABLE void setSeverityFilter(const QString &severity);
    Q_INVOKABLE void setTypeFilter(const QString &type);
    Q_INVOKABLE void setSearchQuery(const QString &query);
    Q_INVOKABLE void showThreatDetail(const QString &threatId);

signals:
    void threatsChanged();
    void detailChanged();
    void pageChanged();
    void filtersChanged();
    void statsChanged();

private:
    BusClient *m_bus;
    QJsonArray m_threats;
    QJsonObject m_threatDetail;
    QJsonObject m_threatStats;
    int m_currentPage;
    int m_totalPages;
    int m_pageSize;
    QString m_severityFilter;
    QString m_typeFilter;
    QString m_searchQuery;
};

#endif
