/****************************************************************************
** Meta object code from reading C++ file 'BusClient.h'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.2)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../src/controllers/BusClient.h"
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'BusClient.h' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 69
#error "This file was generated using the moc from 6.10.2. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

#ifndef Q_CONSTINIT
#define Q_CONSTINIT
#endif

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QT_WARNING_DISABLE_GCC("-Wuseless-cast")
namespace {
struct qt_meta_tag_ZN9BusClientE_t {};
} // unnamed namespace

template <> constexpr inline auto BusClient::qt_create_metaobjectdata<qt_meta_tag_ZN9BusClientE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "BusClient",
        "connectToBus",
        "",
        "socketPath",
        "disconnectFromBus",
        "isConnected",
        "getSystemState",
        "QJsonObject",
        "getThreats",
        "QJsonArray",
        "uint32_t",
        "limit",
        "offset",
        "severity",
        "type",
        "query",
        "getThreatDetail",
        "threatId",
        "getUvmStatus",
        "getDeceptionStatus",
        "getMutationStatus",
        "getGanStatus",
        "getResourceBreakdown",
        "startSweep",
        "full",
        "stopSweep",
        "pauseProtection",
        "minutes",
        "resumeProtection",
        "rotateDecoys",
        "forceMutation",
        "startGanTraining",
        "getConfig",
        "key",
        "setConfig",
        "value",
        "exportForensicReport",
        "path",
        "exportDiagnostics",
        "checkForUpdates",
        "installUpdate"
    };

    QtMocHelpers::UintData qt_methods {
        // Method 'connectToBus'
        QtMocHelpers::MethodData<bool(const QString &)>(1, 2, QMC::AccessPublic, QMetaType::Bool, {{
            { QMetaType::QString, 3 },
        }}),
        // Method 'disconnectFromBus'
        QtMocHelpers::MethodData<void()>(4, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'isConnected'
        QtMocHelpers::MethodData<bool() const>(5, 2, QMC::AccessPublic, QMetaType::Bool),
        // Method 'getSystemState'
        QtMocHelpers::MethodData<QJsonObject()>(6, 2, QMC::AccessPublic, 0x80000000 | 7),
        // Method 'getThreats'
        QtMocHelpers::MethodData<QJsonArray(uint32_t, uint32_t, const QString &, const QString &, const QString &)>(8, 2, QMC::AccessPublic, 0x80000000 | 9, {{
            { 0x80000000 | 10, 11 }, { 0x80000000 | 10, 12 }, { QMetaType::QString, 13 }, { QMetaType::QString, 14 },
            { QMetaType::QString, 15 },
        }}),
        // Method 'getThreatDetail'
        QtMocHelpers::MethodData<QJsonObject(const QString &)>(16, 2, QMC::AccessPublic, 0x80000000 | 7, {{
            { QMetaType::QString, 17 },
        }}),
        // Method 'getUvmStatus'
        QtMocHelpers::MethodData<QJsonArray()>(18, 2, QMC::AccessPublic, 0x80000000 | 9),
        // Method 'getDeceptionStatus'
        QtMocHelpers::MethodData<QJsonObject()>(19, 2, QMC::AccessPublic, 0x80000000 | 7),
        // Method 'getMutationStatus'
        QtMocHelpers::MethodData<QJsonObject()>(20, 2, QMC::AccessPublic, 0x80000000 | 7),
        // Method 'getGanStatus'
        QtMocHelpers::MethodData<QJsonObject()>(21, 2, QMC::AccessPublic, 0x80000000 | 7),
        // Method 'getResourceBreakdown'
        QtMocHelpers::MethodData<QJsonObject()>(22, 2, QMC::AccessPublic, 0x80000000 | 7),
        // Method 'startSweep'
        QtMocHelpers::MethodData<int(bool)>(23, 2, QMC::AccessPublic, QMetaType::Int, {{
            { QMetaType::Bool, 24 },
        }}),
        // Method 'stopSweep'
        QtMocHelpers::MethodData<int()>(25, 2, QMC::AccessPublic, QMetaType::Int),
        // Method 'pauseProtection'
        QtMocHelpers::MethodData<int(uint32_t)>(26, 2, QMC::AccessPublic, QMetaType::Int, {{
            { 0x80000000 | 10, 27 },
        }}),
        // Method 'resumeProtection'
        QtMocHelpers::MethodData<int()>(28, 2, QMC::AccessPublic, QMetaType::Int),
        // Method 'rotateDecoys'
        QtMocHelpers::MethodData<int()>(29, 2, QMC::AccessPublic, QMetaType::Int),
        // Method 'forceMutation'
        QtMocHelpers::MethodData<int()>(30, 2, QMC::AccessPublic, QMetaType::Int),
        // Method 'startGanTraining'
        QtMocHelpers::MethodData<int()>(31, 2, QMC::AccessPublic, QMetaType::Int),
        // Method 'getConfig'
        QtMocHelpers::MethodData<QJsonObject(const QString &)>(32, 2, QMC::AccessPublic, 0x80000000 | 7, {{
            { QMetaType::QString, 33 },
        }}),
        // Method 'setConfig'
        QtMocHelpers::MethodData<int(const QString &, const QString &)>(34, 2, QMC::AccessPublic, QMetaType::Int, {{
            { QMetaType::QString, 33 }, { QMetaType::QString, 35 },
        }}),
        // Method 'exportForensicReport'
        QtMocHelpers::MethodData<int(const QString &, const QString &)>(36, 2, QMC::AccessPublic, QMetaType::Int, {{
            { QMetaType::QString, 17 }, { QMetaType::QString, 37 },
        }}),
        // Method 'exportDiagnostics'
        QtMocHelpers::MethodData<int(const QString &)>(38, 2, QMC::AccessPublic, QMetaType::Int, {{
            { QMetaType::QString, 37 },
        }}),
        // Method 'checkForUpdates'
        QtMocHelpers::MethodData<QJsonObject()>(39, 2, QMC::AccessPublic, 0x80000000 | 7),
        // Method 'installUpdate'
        QtMocHelpers::MethodData<int()>(40, 2, QMC::AccessPublic, QMetaType::Int),
    };
    QtMocHelpers::UintData qt_properties {
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<BusClient, qt_meta_tag_ZN9BusClientE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject BusClient::staticMetaObject = { {
    QMetaObject::SuperData::link<QObject::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN9BusClientE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN9BusClientE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN9BusClientE_t>.metaTypes,
    nullptr
} };

void BusClient::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<BusClient *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: { bool _r = _t->connectToBus((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<bool*>(_a[0]) = std::move(_r); }  break;
        case 1: _t->disconnectFromBus(); break;
        case 2: { bool _r = _t->isConnected();
            if (_a[0]) *reinterpret_cast<bool*>(_a[0]) = std::move(_r); }  break;
        case 3: { QJsonObject _r = _t->getSystemState();
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 4: { QJsonArray _r = _t->getThreats((*reinterpret_cast<std::add_pointer_t<uint32_t>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<uint32_t>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[3])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[4])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[5])));
            if (_a[0]) *reinterpret_cast<QJsonArray*>(_a[0]) = std::move(_r); }  break;
        case 5: { QJsonObject _r = _t->getThreatDetail((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 6: { QJsonArray _r = _t->getUvmStatus();
            if (_a[0]) *reinterpret_cast<QJsonArray*>(_a[0]) = std::move(_r); }  break;
        case 7: { QJsonObject _r = _t->getDeceptionStatus();
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 8: { QJsonObject _r = _t->getMutationStatus();
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 9: { QJsonObject _r = _t->getGanStatus();
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 10: { QJsonObject _r = _t->getResourceBreakdown();
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 11: { int _r = _t->startSweep((*reinterpret_cast<std::add_pointer_t<bool>>(_a[1])));
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 12: { int _r = _t->stopSweep();
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 13: { int _r = _t->pauseProtection((*reinterpret_cast<std::add_pointer_t<uint32_t>>(_a[1])));
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 14: { int _r = _t->resumeProtection();
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 15: { int _r = _t->rotateDecoys();
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 16: { int _r = _t->forceMutation();
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 17: { int _r = _t->startGanTraining();
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 18: { QJsonObject _r = _t->getConfig((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 19: { int _r = _t->setConfig((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])));
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 20: { int _r = _t->exportForensicReport((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])));
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 21: { int _r = _t->exportDiagnostics((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 22: { QJsonObject _r = _t->checkForUpdates();
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 23: { int _r = _t->installUpdate();
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        default: ;
        }
    }
}

const QMetaObject *BusClient::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *BusClient::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN9BusClientE_t>.strings))
        return static_cast<void*>(this);
    return QObject::qt_metacast(_clname);
}

int BusClient::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QObject::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 24)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 24;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 24)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 24;
    }
    return _id;
}
QT_WARNING_POP
