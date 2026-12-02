// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import android.view.Gravity;
import android.view.Surface;
import android.view.TextureView;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.TextView;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Lightweight Camera2 + ZXing Core (Apache-2.0) QR scanner.
 * Zero Google Play Services dependencies.
 */
public class QrScanActivity extends Activity {
    private static final String TAG = "HermesAdbQrScan";
    public static final String EXTRA_SCANNED_URI = "scanned_uri";

    private TextureView textureView;
    private final Object cameraLock = new Object();
    private volatile boolean paused = false;
    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private ImageReader imageReader;
    private HandlerThread bgThread;
    private Handler bgHandler;
    private final AtomicBoolean found = new AtomicBoolean(false);
    private final QRCodeReader qrReader = new QRCodeReader();
    private final Map<DecodeHintType, Object> decodeHints = new EnumMap<>(DecodeHintType.class);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        decodeHints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);

        textureView = new TextureView(this);
        root.addView(textureView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        TextView hint = new TextView(this);
        hint.setText("Point camera at Hermes ADB Tunnel QR code");
        hint.setTextColor(Color.WHITE);
        hint.setBackgroundColor(0x99000000);
        hint.setPadding(32, 24, 32, 24);
        hint.setGravity(Gravity.CENTER);
        FrameLayout.LayoutParams hintLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.TOP);
        root.addView(hint, hintLp);

        Button cancelBtn = new Button(this);
        cancelBtn.setText("Cancel");
        cancelBtn.setOnClickListener(v -> {
            setResult(RESULT_CANCELED);
            finish();
        });
        FrameLayout.LayoutParams btnLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        btnLp.bottomMargin = 64;
        root.addView(cancelBtn, btnLp);

        setContentView(root);
    }

    @Override
    protected void onResume() {
        super.onResume();
        paused = false;
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            setResult(RESULT_CANCELED);
            finish();
            return;
        }
        startBgThread();
        if (textureView.isAvailable()) {
            openCamera();
        } else {
            textureView.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
                @Override
                public void onSurfaceTextureAvailable(SurfaceTexture surface, int width, int height) {
                    openCamera();
                }

                @Override
                public void onSurfaceTextureSizeChanged(SurfaceTexture surface, int width, int height) {
                }

                @Override
                public boolean onSurfaceTextureDestroyed(SurfaceTexture surface) {
                    return true;
                }

                @Override
                public void onSurfaceTextureUpdated(SurfaceTexture surface) {
                }
            });
        }
    }

    @Override
    protected void onPause() {
        paused = true;
        closeCamera();
        stopBgThread();
        super.onPause();
    }

    private void startBgThread() {
        bgThread = new HandlerThread("QrCameraBg");
        bgThread.start();
        bgHandler = new Handler(bgThread.getLooper());
    }

    private void stopBgThread() {
        if (bgThread != null) {
            bgThread.quitSafely();
            try {
                bgThread.join(1000);
            } catch (InterruptedException ignored) {
            }
            bgThread = null;
            bgHandler = null;
        }
    }

    private void openCamera() {
        CameraManager mgr = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
        if (mgr == null) {
            finish();
            return;
        }
        try {
            String backId = null;
            for (String id : mgr.getCameraIdList()) {
                CameraCharacteristics ch = mgr.getCameraCharacteristics(id);
                Integer facing = ch.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    backId = id;
                    break;
                }
            }
            if (backId == null) {
                String[] ids = mgr.getCameraIdList();
                if (ids.length == 0) {
                    finish();
                    return;
                }
                backId = ids[0];
            }
            imageReader = ImageReader.newInstance(640, 480, ImageFormat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(this::onImageAvailable, bgHandler);
            mgr.openCamera(backId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    synchronized (cameraLock) {
                        if (paused || isFinishing()) {
                            camera.close();
                            return;
                        }
                        cameraDevice = camera;
                    }
                    startPreview();
                }

                @Override
                public void onDisconnected(CameraDevice camera) {
                    synchronized (cameraLock) {
                        camera.close();
                        if (cameraDevice == camera) {
                            cameraDevice = null;
                        }
                    }
                }

                @Override
                public void onError(CameraDevice camera, int error) {
                    synchronized (cameraLock) {
                        camera.close();
                        if (cameraDevice == camera) {
                            cameraDevice = null;
                        }
                    }
                    finish();
                }
            }, bgHandler);
        } catch (Throwable t) {
            Log.e(TAG, "Failed to open camera", t);
            finish();
        }
    }

    private void startPreview() {
        if (cameraDevice == null || textureView.getSurfaceTexture() == null || imageReader == null) {
            return;
        }
        try {
            SurfaceTexture st = textureView.getSurfaceTexture();
            st.setDefaultBufferSize(640, 480);
            Surface previewSurface = new Surface(st);
            Surface readerSurface = imageReader.getSurface();

            CaptureRequest.Builder req = cameraDevice.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            req.addTarget(previewSurface);
            req.addTarget(readerSurface);
            req.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);

            cameraDevice.createCaptureSession(
                    Arrays.asList(previewSurface, readerSurface),
                    new CameraCaptureSession.StateCallback() {
                        @Override
                        public void onConfigured(CameraCaptureSession session) {
                            captureSession = session;
                            try {
                                session.setRepeatingRequest(req.build(), null, bgHandler);
                            } catch (Throwable t) {
                                Log.e(TAG, "Repeating request failed", t);
                            }
                        }

                        @Override
                        public void onConfigureFailed(CameraCaptureSession session) {
                            finish();
                        }
                    },
                    bgHandler
            );
        } catch (Throwable t) {
            Log.e(TAG, "Failed to start preview", t);
        }
    }

    private void onImageAvailable(ImageReader reader) {
        Image image = reader.acquireLatestImage();
        if (image == null) {
            return;
        }
        try {
            if (found.get()) {
                return;
            }
            Image.Plane yPlane = image.getPlanes()[0];
            ByteBuffer buf = yPlane.getBuffer();
            int width = image.getWidth();
            int height = image.getHeight();
            int rowStride = yPlane.getRowStride();
            byte[] yData = new byte[width * height];
            if (rowStride == width) {
                buf.get(yData);
            } else {
                for (int r = 0; r < height; r++) {
                    buf.position(r * rowStride);
                    buf.get(yData, r * width, width);
                }
            }
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    yData, width, height, 0, 0, width, height, false);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
            try {
                Result res = qrReader.decode(bitmap, decodeHints);
                String text = res != null ? res.getText() : null;
                if (text != null && (text.startsWith("hermes-adb://pair?") || text.contains("/adb-tunnel/enroll/"))) {
                    if (found.compareAndSet(false, true)) {
                        runOnUiThread(() -> {
                            Intent out = new Intent();
                            out.putExtra(EXTRA_SCANNED_URI, text);
                            setResult(RESULT_OK, out);
                            finish();
                        });
                    }
                }
            } catch (Throwable ignored) {
                // Not found in this frame
            } finally {
                qrReader.reset();
            }
        } finally {
            image.close();
        }
    }

    private void closeCamera() {
        if (captureSession != null) {
            try {
                captureSession.close();
            } catch (Throwable ignored) {
            }
            captureSession = null;
        }
        if (cameraDevice != null) {
            try {
                cameraDevice.close();
            } catch (Throwable ignored) {
            }
            cameraDevice = null;
        }
        if (imageReader != null) {
            try {
                imageReader.close();
            } catch (Throwable ignored) {
            }
            imageReader = null;
        }
    }
}
