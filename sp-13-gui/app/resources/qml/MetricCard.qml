import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    id: card
    height: 100
    radius: 12
    color: "#11161D"
    border.color: "#1A1F2B"

    property string title: ""
    property string value: ""
    property string accentColor: "#00E676"

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 8

        Text {
            text: card.title
            color: "#8B95A8"
            font.pixelSize: 11
            font.letterSpacing: 1
        }

        Text {
            text: card.value
            color: card.accentColor
            font.pixelSize: 22
            font.bold: true
            elide: Text.ElideRight
            maximumLineCount: 1
        }
    }
}
