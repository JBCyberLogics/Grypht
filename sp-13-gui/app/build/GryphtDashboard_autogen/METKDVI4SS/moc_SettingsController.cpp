/****************************************************************************
** Meta object code from reading C++ file 'SettingsController.h'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.2)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../src/controllers/SettingsController.h"
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'SettingsController.h' doesn't include <QObject>."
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
struct qt_meta_tag_ZN18SettingsControllerE_t {};
} // unnamed namespace

template <> constexpr inline auto SettingsController::qt_create_metaobjectdata<qt_meta_tag_ZN18SettingsControllerE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "SettingsController",
        "sectionChanged",
        "",
        "configChanged",
        "updateChanged",
        "refreshConfig",
        "saveConfig",
        "key",
        "value",
        "checkUpdates",
        "installUpdate",
        "exportDiagnostics",
        "path",
        "currentSection",
        "generalConfig",
        "QJsonObject",
        "cloudConfig",
        "notificationsConfig",
        "sweepConfig",
        "integrationsConfig",
        "updateStatus",
        "whitelist",
        "QJsonArray",
        "systemInfo"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'sectionChanged'
        QtMocHelpers::SignalData<void()>(1, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'configChanged'
        QtMocHelpers::SignalData<void()>(3, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'updateChanged'
        QtMocHelpers::SignalData<void()>(4, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'refreshConfig'
        QtMocHelpers::MethodData<void()>(5, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'saveConfig'
        QtMocHelpers::MethodData<int(const QString &, const QString &)>(6, 2, QMC::AccessPublic, QMetaType::Int, {{
            { QMetaType::QString, 7 }, { QMetaType::QString, 8 },
        }}),
        // Method 'checkUpdates'
        QtMocHelpers::MethodData<void()>(9, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'installUpdate'
        QtMocHelpers::MethodData<int()>(10, 2, QMC::AccessPublic, QMetaType::Int),
        // Method 'exportDiagnostics'
        QtMocHelpers::MethodData<int(const QString &)>(11, 2, QMC::AccessPublic, QMetaType::Int, {{
            { QMetaType::QString, 12 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
        // property 'currentSection'
        QtMocHelpers::PropertyData<QString>(13, QMetaType::QString, QMC::DefaultPropertyFlags | QMC::Writable | QMC::StdCppSet, 0),
        // property 'generalConfig'
        QtMocHelpers::PropertyData<QJsonObject>(14, 0x80000000 | 15, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'cloudConfig'
        QtMocHelpers::PropertyData<QJsonObject>(16, 0x80000000 | 15, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'notificationsConfig'
        QtMocHelpers::PropertyData<QJsonObject>(17, 0x80000000 | 15, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'sweepConfig'
        QtMocHelpers::PropertyData<QJsonObject>(18, 0x80000000 | 15, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'integrationsConfig'
        QtMocHelpers::PropertyData<QJsonObject>(19, 0x80000000 | 15, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'updateStatus'
        QtMocHelpers::PropertyData<QJsonObject>(20, 0x80000000 | 15, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 2),
        // property 'whitelist'
        QtMocHelpers::PropertyData<QJsonArray>(21, 0x80000000 | 22, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'systemInfo'
        QtMocHelpers::PropertyData<QJsonObject>(23, 0x80000000 | 15, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<SettingsController, qt_meta_tag_ZN18SettingsControllerE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject SettingsController::staticMetaObject = { {
    QMetaObject::SuperData::link<QObject::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN18SettingsControllerE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN18SettingsControllerE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN18SettingsControllerE_t>.metaTypes,
    nullptr
} };

void SettingsController::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<SettingsController *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->sectionChanged(); break;
        case 1: _t->configChanged(); break;
        case 2: _t->updateChanged(); break;
        case 3: _t->refreshConfig(); break;
        case 4: { int _r = _t->saveConfig((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])));
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 5: _t->checkUpdates(); break;
        case 6: { int _r = _t->installUpdate();
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        case 7: { int _r = _t->exportDiagnostics((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<int*>(_a[0]) = std::move(_r); }  break;
        default: ;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (SettingsController::*)()>(_a, &SettingsController::sectionChanged, 0))
            return;
        if (QtMocHelpers::indexOfMethod<void (SettingsController::*)()>(_a, &SettingsController::configChanged, 1))
            return;
        if (QtMocHelpers::indexOfMethod<void (SettingsController::*)()>(_a, &SettingsController::updateChanged, 2))
            return;
    }
    if (_c == QMetaObject::ReadProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: *reinterpret_cast<QString*>(_v) = _t->currentSection(); break;
        case 1: *reinterpret_cast<QJsonObject*>(_v) = _t->generalConfig(); break;
        case 2: *reinterpret_cast<QJsonObject*>(_v) = _t->cloudConfig(); break;
        case 3: *reinterpret_cast<QJsonObject*>(_v) = _t->notificationsConfig(); break;
        case 4: *reinterpret_cast<QJsonObject*>(_v) = _t->sweepConfig(); break;
        case 5: *reinterpret_cast<QJsonObject*>(_v) = _t->integrationsConfig(); break;
        case 6: *reinterpret_cast<QJsonObject*>(_v) = _t->updateStatus(); break;
        case 7: *reinterpret_cast<QJsonArray*>(_v) = _t->whitelist(); break;
        case 8: *reinterpret_cast<QJsonObject*>(_v) = _t->systemInfo(); break;
        default: break;
        }
    }
    if (_c == QMetaObject::WriteProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: _t->setCurrentSection(*reinterpret_cast<QString*>(_v)); break;
        default: break;
        }
    }
}

const QMetaObject *SettingsController::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *SettingsController::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN18SettingsControllerE_t>.strings))
        return static_cast<void*>(this);
    return QObject::qt_metacast(_clname);
}

int SettingsController::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QObject::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 8)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 8;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 8)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 8;
    }
    if (_c == QMetaObject::ReadProperty || _c == QMetaObject::WriteProperty
            || _c == QMetaObject::ResetProperty || _c == QMetaObject::BindableProperty
            || _c == QMetaObject::RegisterPropertyMetaType) {
        qt_static_metacall(this, _c, _id, _a);
        _id -= 9;
    }
    return _id;
}

// SIGNAL 0
void SettingsController::sectionChanged()
{
    QMetaObject::activate(this, &staticMetaObject, 0, nullptr);
}

// SIGNAL 1
void SettingsController::configChanged()
{
    QMetaObject::activate(this, &staticMetaObject, 1, nullptr);
}

// SIGNAL 2
void SettingsController::updateChanged()
{
    QMetaObject::activate(this, &staticMetaObject, 2, nullptr);
}
QT_WARNING_POP
