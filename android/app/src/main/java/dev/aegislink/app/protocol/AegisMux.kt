package dev.aegislink.app.protocol

import org.json.JSONObject
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Exact Kotlin implementation of the AegisMux v1 binary framing protocol.
 * Wire-compatible with pc/aegislink/protocol.py.
 */
object AegisMux {
    const val MAGIC_BYTE: Byte = 0xAE.toByte()
    const val VERSION_BYTE: Byte = 0x01
    const val HEADER_SIZE: Int = 12
    const val MAX_PAYLOAD_SIZE: Int = 1048576
    const val STREAM_CHUNK_SIZE: Int = 65536

    enum class FrameType(val code: Byte) {
        CTRL_JSON(0x01),
        STREAM_OPEN(0x02),
        STREAM_OPEN_ACK(0x03),
        STREAM_DATA(0x04),
        STREAM_CLOSE(0x05),
        PING(0x06),
        PONG(0x07);

        companion object {
            fun fromCode(code: Byte): FrameType =
                entries.firstOrNull { it.code == code }
                    ?: throw IOException("Unknown AegisMux frame type: 0x${"%02x".format(code)}")
        }
    }

    data class Frame(
        val type: FrameType,
        val streamId: Int,
        val payload: ByteArray = ByteArray(0),
        val flags: Byte = 0,
    ) {
        fun encode(): ByteArray {
            if (payload.size > MAX_PAYLOAD_SIZE) {
                throw IOException("Payload ${payload.size} exceeds max $MAX_PAYLOAD_SIZE")
            }
            val buf = ByteBuffer.allocate(HEADER_SIZE + payload.size).order(ByteOrder.BIG_ENDIAN)
            buf.put(MAGIC_BYTE)
            buf.put(VERSION_BYTE)
            buf.put(type.code)
            buf.put(flags)
            buf.putInt(streamId)
            buf.putInt(payload.size)
            buf.put(payload)
            return buf.array()
        }

        fun jsonPayload(): JSONObject = JSONObject(payload.toString(Charsets.UTF_8))

        companion object {
            fun ctrlJson(obj: JSONObject): Frame =
                Frame(FrameType.CTRL_JSON, 0, obj.toString().toByteArray(Charsets.UTF_8))

            fun streamOpen(streamId: Int, body: JSONObject): Frame =
                Frame(FrameType.STREAM_OPEN, streamId, body.toString().toByteArray(Charsets.UTF_8))

            fun streamOpenAck(
                streamId: Int,
                ok: Boolean,
                error: String? = null,
                extra: JSONObject? = null,
            ): Frame {
                val obj = extra ?: JSONObject()
                obj.put("ok", ok)
                if (error != null) obj.put("error", error)
                return Frame(FrameType.STREAM_OPEN_ACK, streamId, obj.toString().toByteArray(Charsets.UTF_8))
            }

            fun streamData(streamId: Int, data: ByteArray, length: Int = data.size): Frame {
                val slice = if (length == data.size) data else data.copyOf(length)
                return Frame(FrameType.STREAM_DATA, streamId, slice)
            }

            fun streamClose(streamId: Int, reason: String = ""): Frame =
                Frame(FrameType.STREAM_CLOSE, streamId, reason.toByteArray(Charsets.UTF_8))

            fun ping(payload: ByteArray = ByteArray(0)): Frame = Frame(FrameType.PING, 0, payload)

            fun pong(payload: ByteArray = ByteArray(0)): Frame = Frame(FrameType.PONG, 0, payload)
        }
    }

    fun readFrame(input: DataInputStream): Frame? {
        val header = ByteArray(HEADER_SIZE)
        try {
            input.readFully(header)
        } catch (_: EOFException) {
            return null
        }

        val buf = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
        val magic = buf.get()
        val version = buf.get()
        val rawType = buf.get()
        val flags = buf.get()
        val streamId = buf.int
        val length = buf.int

        if (magic != MAGIC_BYTE) {
            throw IOException("Invalid AegisMux magic byte: 0x${"%02x".format(magic)}")
        }
        if (version != VERSION_BYTE) {
            throw IOException("Unsupported AegisMux version: $version")
        }
        if (length < 0 || length > MAX_PAYLOAD_SIZE) {
            throw IOException("Invalid AegisMux payload length: $length")
        }

        val payload = ByteArray(length)
        if (length > 0) {
            input.readFully(payload)
        }
        return Frame(FrameType.fromCode(rawType), streamId, payload, flags)
    }

    class SynchronizedWriter(private val out: OutputStream) {
        private val lock = Any()

        fun writeFrame(frame: Frame) {
            val encoded = frame.encode()
            synchronized(lock) {
                out.write(encoded)
                out.flush()
            }
        }

        fun writeStreamChunks(streamId: Int, data: ByteArray, length: Int) {
            var offset = 0
            while (offset < length) {
                val chunkLen = minOf(STREAM_CHUNK_SIZE, length - offset)
                val chunk = data.copyOfRange(offset, offset + chunkLen)
                writeFrame(Frame.streamData(streamId, chunk))
                offset += chunkLen
            }
        }
    }
}
