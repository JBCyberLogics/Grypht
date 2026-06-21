cmake_minimum_required(VERSION 3.21)
project(GryphtDashboard VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

find_package(Qt6 6.5 REQUIRED COMPONENTS
    Core Gui Widgets Qml Quick Charts Svg Network
)

set(BRIDGE_LIB_PATH "${CMAKE_SOURCE_DIR}/../../target/release")
if(WIN32)
    set(BRIDGE_LIB "${BRIDGE_LIB_PATH}/grypht_dashboard_bridge.dll")
elseif(APPLE)
    set(BRIDGE_LIB "${BRIDGE_LIB_PATH}/libgrypht_dashboard_bridge.dylib")
else()
    set(BRIDGE_LIB "${BRIDGE_LIB_PATH}/libgrypht_dashboard_bridge.so")
endif()

set(SOURCES
    src/main.cpp
    src/controllers/BusClient.cpp
    src/controllers/SystemController.cpp
    src/controllers/ThreatController.cpp
    src/controllers/ShieldController.cpp
    src/controllers/SettingsController.cpp
)

set(HEADERS
    src/controllers/BusClient.h
    src/controllers/SystemController.h
    src/controllers/ThreatController.h
    src/controllers/ShieldController.h
    src/controllers/SettingsController.h
)

add_executable(GryphtDashboard ${SOURCES} ${HEADERS})

target_link_libraries(GryphtDashboard PRIVATE
    Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Qml Qt6::Quick
    Qt6::Charts Qt6::Svg Qt6::Network
)

qt_add_qml_module(GryphtDashboard
    URI GryphtDashboard
    VERSION 1.0
    QML_FILES
        resources/qml/MainWindow.qml
        resources/qml/HomeView.qml
        resources/qml/ThreatsView.qml
        resources/qml/SystemView.qml
        resources/qml/ShieldView.qml
        resources/qml/SettingsView.qml
        resources/qml/NavigationRail.qml
        resources/qml/MetricCard.qml
        resources/qml/themes/DarkTheme.qml
        resources/qml/themes/LightTheme.qml
        resources/qml/themes/HighContrastTheme.qml
)

add_custom_command(TARGET GryphtDashboard POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${BRIDGE_LIB}"
        "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/"
    COMMAND_EXPAND_LISTS
    COMMENT "Copying bridge library to output directory"
)
