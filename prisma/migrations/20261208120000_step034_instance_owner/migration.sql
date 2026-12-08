ALTER TABLE "Instance" ADD COLUMN "ownerExternalProvider" TEXT;
ALTER TABLE "Instance" ADD COLUMN "ownerExternalSubject" TEXT;
CREATE UNIQUE INDEX "Instance_ownerExternalProvider_ownerExternalSubject_key"
ON "Instance"("ownerExternalProvider", "ownerExternalSubject");
