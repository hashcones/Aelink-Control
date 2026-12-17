package dev.ayelink.app.files

import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsProvider
import android.webkit.MimeTypeMap
import dev.ayelink.app.service.AegisTunnelService
import dev.ayelink.app.service.ConnectionState
import dev.ayelink.app.service.FileEntry
import java.io.File
import java.io.FileNotFoundException

/**
 * Storage Access Framework (SAF) DocumentsProvider exposing the connected PC's shared folder
 * ("Aye-Link PC") directly inside Android's Files app and system file picker — just like
 * Termux or pCloud. All traffic rides over the live TLS 1.3 + mTLS tunnel.
 */
class AyeLinkDocumentsProvider : DocumentsProvider() {

    private val ioThread = HandlerThread("AyeLinkSAF").apply { start() }
    private val ioHandler by lazy { Handler(ioThread.looper) }

    override fun onCreate(): Boolean = true

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        val st = AegisTunnelService.state.value
        val connected = st.connectionState == ConnectionState.CONNECTED
        val pcLabel = st.pcName.ifBlank { "PC" }
        result.newRow().apply {
            add(DocumentsContract.Root.COLUMN_ROOT_ID, ROOT_ID)
            add(DocumentsContract.Root.COLUMN_DOCUMENT_ID, ROOT_DOC_ID)
            add(DocumentsContract.Root.COLUMN_TITLE, "Aye-Link ($pcLabel)")
            add(
                DocumentsContract.Root.COLUMN_SUMMARY,
                if (connected) "Connected via mTLS" else "Open Aye-Link to connect",
            )
            add(
                DocumentsContract.Root.COLUMN_FLAGS,
                DocumentsContract.Root.FLAG_SUPPORTS_CREATE,
            )
            add(DocumentsContract.Root.COLUMN_ICON, android.R.drawable.ic_menu_share)
            add(DocumentsContract.Root.COLUMN_MIME_TYPES, "*/*")
        }
        return result
    }

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        if (documentId == ROOT_DOC_ID) {
            val pcName = AegisTunnelService.state.value.pcName.ifBlank { "PC" }
            addDirRow(result, ROOT_DOC_ID, "Aye-Link ($pcName)")
            return result
        }
        val rel = docIdToPath(documentId)
        val parent = rel.substringBeforeLast('/', "")
        val name = rel.substringAfterLast('/')
        val entries = AegisTunnelService.listPcFilesBlocking(parent)
        val match = entries.firstOrNull { it.name == name }
        if (match != null) {
            addEntryRow(result, documentId, match)
        } else {
            // Fallback row if queried directly
            addDirRow(result, documentId, name)
        }
        return result
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        val relDir = docIdToPath(parentDocumentId)
        val entries = AegisTunnelService.listPcFilesBlocking(relDir)
        for (entry in entries) {
            val childRel = if (relDir.isEmpty()) entry.name else "$relDir/${entry.name}"
            addEntryRow(result, pathToDocId(childRel), entry)
        }
        return result
    }

    override fun createDocument(
        parentDocumentId: String,
        mimeType: String,
        displayName: String,
    ): String {
        val relDir = docIdToPath(parentDocumentId)
        val safeName = displayName.replace('/', '_').replace('\\', '_').ifBlank { "untitled" }
        val relPath = if (relDir.isEmpty()) safeName else "$relDir/$safeName"
        return pathToDocId(relPath)
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        val relPath = docIdToPath(documentId)
        val cacheDir = File(context!!.cacheDir, "saf_cache").apply { mkdirs() }
        val safeTmpName = relPath.replace('/', '_').replace('\\', '_').ifBlank { "file" }
        val tmpFile = File(cacheDir, "${System.currentTimeMillis()}_$safeTmpName")

        val isWrite = mode.contains("w")
        if (isWrite) {
            tmpFile.createNewFile()
            return ParcelFileDescriptor.open(
                tmpFile,
                ParcelFileDescriptor.parseMode(mode),
                ioHandler,
            ) {
                // Upload the written file to the PC when the client closes the descriptor
                AegisTunnelService.uploadFileFromFileBlocking(tmpFile, relPath)
                tmpFile.delete()
            }
        }

        val ok = AegisTunnelService.downloadPcFileToFileBlocking(relPath, tmpFile)
        if (!ok || !tmpFile.exists()) {
            tmpFile.delete()
            throw FileNotFoundException("Unable to fetch PC file: $relPath")
        }
        return ParcelFileDescriptor.open(
            tmpFile,
            ParcelFileDescriptor.MODE_READ_ONLY,
            ioHandler,
        ) {
            tmpFile.delete()
        }
    }

    private fun addDirRow(cursor: MatrixCursor, docId: String, name: String) {
        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, docId)
            add(DocumentsContract.Document.COLUMN_DISPLAY_NAME, name)
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.MIME_TYPE_DIR)
            add(DocumentsContract.Document.COLUMN_FLAGS, DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE)
            add(DocumentsContract.Document.COLUMN_SIZE, 0L)
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, System.currentTimeMillis())
        }
    }

    private fun addEntryRow(cursor: MatrixCursor, docId: String, entry: FileEntry) {
        val mime = if (entry.isDir) {
            DocumentsContract.Document.MIME_TYPE_DIR
        } else {
            guessMimeType(entry.name)
        }
        val flags = if (entry.isDir) {
            DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE
        } else {
            DocumentsContract.Document.FLAG_SUPPORTS_WRITE
        }
        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, docId)
            add(DocumentsContract.Document.COLUMN_DISPLAY_NAME, entry.name)
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, mime)
            add(DocumentsContract.Document.COLUMN_FLAGS, flags)
            add(DocumentsContract.Document.COLUMN_SIZE, entry.size)
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, entry.mtime * 1000L)
        }
    }

    private fun guessMimeType(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        if (ext.isEmpty()) return "application/octet-stream"
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    private fun pathToDocId(relPath: String): String =
        if (relPath.isBlank()) ROOT_DOC_ID else "$DOC_PREFIX$relPath"

    private fun docIdToPath(docId: String): String =
        if (docId == ROOT_DOC_ID) "" else docId.removePrefix(DOC_PREFIX)

    companion object {
        private const val ROOT_ID = "ayelink_pc_root"
        private const val ROOT_DOC_ID = "pc:/"
        private const val DOC_PREFIX = "pc:/"

        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            DocumentsContract.Root.COLUMN_ROOT_ID,
            DocumentsContract.Root.COLUMN_DOCUMENT_ID,
            DocumentsContract.Root.COLUMN_TITLE,
            DocumentsContract.Root.COLUMN_SUMMARY,
            DocumentsContract.Root.COLUMN_FLAGS,
            DocumentsContract.Root.COLUMN_ICON,
            DocumentsContract.Root.COLUMN_MIME_TYPES,
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_FLAGS,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
        )
    }
}
