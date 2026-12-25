package org.kysecurity.authenticator

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Test
import org.w3c.dom.Element

/** Android copies every domain a section doesn't exclude, so each has to be named. */
class BackupRulesTest {
    private val domains = setOf(
        "root", "file", "database", "sharedpref", "external", "device_root", "device_file", "device_database", "device_sharedpref",
    )

    @Test fun nothingLeavesThePhoneInABackupOrATransfer() {
        val rules = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File("src/main/res/xml/data_extraction_rules.xml")).documentElement
        for (name in listOf("cloud-backup", "device-transfer")) {
            val section = rules.getElementsByTagName(name).item(0) as Element
            assertEquals(name, 0, section.getElementsByTagName("include").length)
            val excluded = section.getElementsByTagName("exclude").let { list -> (0 until list.length).map { list.item(it) as Element } }
            assertEquals(name, domains, excluded.filter { it.getAttribute("path") == "." }.map { it.getAttribute("domain") }.toSet())
        }
    }
}
